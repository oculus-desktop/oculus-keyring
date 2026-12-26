//! One registration or sign-in, with a security key or a phone.

use std::{sync::Mutex, time::Duration};

use futures::stream::{FuturesUnordered, StreamExt};
use libwebauthn::{
    ops::webauthn::{
        DatFilePublicSuffixList, GetAssertionRequest, JsonFormat, MakeCredentialRequest, OriginValidation, RelatedOrigins,
        RequestOrigin, RequestSettings, WebAuthnIDLResponse,
    },
    proto::CtapError,
    transport::{
        hid::{device::HidDevice, list_devices},
        hybrid::{
            channel::{HybridUxUpdate, PxpUpdate},
            qr_code_device::{PxpQrCodeDevice, PxpTransports, QrCodeOperationHint},
        },
        Channel, ChannelSettings, Device,
    },
    webauthn::{error::WebAuthnError, WebAuthn},
    PinNotSetUpdate, PinRequiredUpdate, UvUpdate,
};
use tokio::sync::{broadcast, mpsc};

/// The longest anyone is waited for, whatever the page asks.
const PATIENCE: Duration = Duration::from_secs(300);

pub struct Request {
    pub phone: bool,
    pub create: bool,
    pub origin: String,
    pub json: String,
}

/// Where security keys come from.
pub enum Keys {
    Plugged,
    /// What a test plugs in
    Given(Box<dyn Fn() -> Vec<HidDevice> + Send>),
}

impl Keys {
    async fn list(&self) -> Result<Vec<HidDevice>, &'static str> {
        match self {
            Keys::Plugged => list_devices().await.map_err(|_| "failed"),
            Keys::Given(list) => Ok(list()),
        }
    }
}

pub struct Sink(Box<dyn Fn(&str, &str) + Send + Sync>);

impl Sink {
    pub fn new(emit: impl Fn(&str, &str) + Send + Sync + 'static) -> Self {
        Self(Box::new(emit))
    }

    pub fn emit(&self, kind: &str, detail: &str) {
        (self.0)(kind, detail)
    }
}

enum Question {
    Pin(PinRequiredUpdate),
    NewPin(PinNotSetUpdate),
}

/// The questions waiting for the person, and where their choice of account goes.
pub struct Answers {
    question: Mutex<Option<Question>>,
    chosen: (mpsc::UnboundedSender<usize>, tokio::sync::Mutex<mpsc::UnboundedReceiver<usize>>),
}

impl Default for Answers {
    fn default() -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        Self { question: Mutex::new(None), chosen: (sender, tokio::sync::Mutex::new(receiver)) }
    }
}

impl Answers {
    pub fn send_pin(&self, pin: &str) {
        let question = self.question.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        // The key may have given up on the question, which the ceremony reports itself
        let _ = match question {
            Some(Question::Pin(update)) => update.send_pin(pin),
            Some(Question::NewPin(update)) => update.set_pin(pin),
            None => Ok(()),
        };
    }

    pub fn choose(&self, index: usize) {
        let _ = self.chosen.0.send(index);
    }

    fn ask(&self, question: Question) {
        *self.question.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(question);
    }
}

/// Passes on what the key wants of the person.
async fn report(mut updates: broadcast::Receiver<UvUpdate>, sink: &Sink, answers: &Answers) {
    while let Ok(update) = updates.recv().await {
        ux(update, sink, answers);
    }
}

fn ux(update: UvUpdate, sink: &Sink, answers: &Answers) {
    match update {
        UvUpdate::PresenceRequired | UvUpdate::UvRetry { .. } => sink.emit("touch", ""),
        UvUpdate::PinRequired(required) => {
            let left = required.attempts_left.map(|left| left.to_string()).unwrap_or_default();
            answers.ask(Question::Pin(required));
            sink.emit("pin", &left);
        }
        UvUpdate::PinNotSet(needed) => {
            answers.ask(Question::NewPin(needed));
            sink.emit("pin-not-set", "");
        }
    }
}

/// What to tell of an error, in the words of the header.
fn reason<E: std::fmt::Debug + std::error::Error + Send + Sync + 'static>(error: &WebAuthnError<E>) -> &'static str {
    match error {
        WebAuthnError::Ctap(CtapError::CredentialExcluded) => "excluded",
        WebAuthnError::Ctap(CtapError::NoCredentials) => "no-credentials",
        WebAuthnError::Ctap(CtapError::PINBlocked | CtapError::PINAuthBlocked | CtapError::UvBlocked) => "pin-blocked",
        WebAuthnError::Ctap(CtapError::PINInvalid) => "pin-invalid",
        WebAuthnError::Ctap(CtapError::OperationDenied | CtapError::KeepAliveCancel) => "denied",
        WebAuthnError::Ctap(CtapError::UserActionTimeout | CtapError::ActionTimeout | CtapError::Timeout) => "timeout",
        WebAuthnError::Ctap(CtapError::UnsupportedAlgorithm | CtapError::UnsupportedOption) => "not-supported",
        _ => "failed",
    }
}

/// Waits for a security key to be there, and for the person to pick one of several by touching it.
async fn security_key(keys: &Keys, sink: &Sink) -> Result<HidDevice, &'static str> {
    let mut asked = false;
    loop {
        let mut devices = keys.list().await?;
        if devices.len() > 1 {
            sink.emit("select", "");
            // One that fails or times out leaves the others waiting
            let mut touched: FuturesUnordered<_> = devices
                .iter_mut()
                .map(|device| async move {
                    let chosen = match device.channel(ChannelSettings::default()).await {
                        Ok(mut channel) => channel.blink_and_wait_for_user_presence(PATIENCE).await.unwrap_or(false),
                        Err(_) => false,
                    };
                    chosen.then(|| device.clone())
                })
                .collect();
            while let Some(device) = touched.next().await {
                if let Some(device) = device {
                    return Ok(device);
                }
            }
            return Err("denied");
        }
        if let Some(device) = devices.pop() {
            return Ok(device);
        }
        if !asked {
            sink.emit("insert", "");
            asked = true;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The request, checked against the origin the way the library does it.
enum Prepared {
    Create(Box<MakeCredentialRequest>),
    Get(Box<GetAssertionRequest>),
}

async fn prepare(request: &Request) -> Result<Prepared, &'static str> {
    let origin: RequestOrigin = request.origin.as_str().try_into().map_err(|_| "security")?;
    let suffixes = DatFilePublicSuffixList::from_system_file().map_err(|_| "failed")?;
    let settings = RequestSettings {
        origin: OriginValidation::Validate { public_suffix_list: &suffixes, related_origins: RelatedOrigins::Disabled },
    };
    let refused = |error: String| if error.contains("Origin") || error.contains("RelyingParty") { "security" } else { "type" };
    Ok(if request.create {
        let prepared = MakeCredentialRequest::prepare(&origin, &request.json, &settings).await;
        Prepared::Create(Box::new(prepared.map_err(|error| refused(format!("{error:?}")))?))
    } else {
        let prepared = GetAssertionRequest::prepare(&origin, &request.json, &settings).await;
        Prepared::Get(Box::new(prepared.map_err(|error| refused(format!("{error:?}")))?))
    })
}

/// The ceremony over an open channel. A wrong PIN asks again.
async fn over<C>(channel: &mut C, request: &Prepared, sink: &Sink, answers: &Answers) -> Result<String, &'static str>
where
    C: Channel + WebAuthn,
{
    match request {
        Prepared::Create(request) => loop {
            match channel.webauthn_make_credential(request).await {
                Ok(response) => return response.to_json_string(request.as_ref(), JsonFormat::default()).map_err(|_| "failed"),
                Err(error) if reason(&error) == "pin-invalid" => continue,
                Err(error) => return Err(reason(&error)),
            }
        },
        Prepared::Get(request) => loop {
            match channel.webauthn_get_assertion(request).await {
                Ok(response) => {
                    let assertion = pick(&response.assertions, sink, answers).await?;
                    return assertion.to_json_string(request.as_ref(), JsonFormat::default()).map_err(|_| "failed");
                }
                Err(error) if reason(&error) == "pin-invalid" => continue,
                Err(error) => return Err(reason(&error)),
            }
        },
    }
}

/// Which of the key's accounts for the site to sign in with.
async fn pick<'a>(
    assertions: &'a [libwebauthn::ops::webauthn::Assertion],
    sink: &Sink,
    answers: &Answers,
) -> Result<&'a libwebauthn::ops::webauthn::Assertion, &'static str> {
    if assertions.len() < 2 {
        return assertions.first().ok_or("no-credentials");
    }
    let accounts: Vec<serde_json::Value> = assertions
        .iter()
        .map(|assertion| {
            let user = assertion.user.as_ref();
            serde_json::json!({
                "name": user.and_then(|user| user.name.clone()).unwrap_or_default(),
                "displayName": user.and_then(|user| user.display_name.clone()).unwrap_or_default(),
            })
        })
        .collect();
    sink.emit("accounts", &serde_json::Value::Array(accounts).to_string());
    let index = answers.chosen.1.lock().await.recv().await.ok_or("failed")?;
    assertions.get(index).ok_or("failed")
}

pub(crate) async fn run(keys: &Keys, request: &Request, sink: &Sink, answers: &Answers) -> Result<String, &'static str> {
    let prepared = prepare(request).await?;
    let ceremony = async {
        if request.phone {
            phone(&prepared, sink, answers).await
        } else {
            let mut device = security_key(keys, sink).await?;
            let mut channel = device.channel(ChannelSettings::default()).await.map_err(|error| reason(&error))?;
            let updates = channel.get_ux_update_receiver();
            tokio::select! {
                result = over(&mut channel, &prepared, sink, answers) => result,
                // Ends only with the channel
                _ = async { report(updates, sink, answers).await; std::future::pending::<()>().await } => Err("failed"),
            }
        }
    };
    tokio::time::timeout(PATIENCE, ceremony).await.unwrap_or(Err("timeout"))
}

/// Passes on what a phone reports. It is "connected", and the QR code can go, only once the phone has been
/// found: the library says it is waiting for the scan as soon as it starts.
pub(crate) fn phone_ux(update: HybridUxUpdate, connected: &mut bool, sink: &Sink, answers: &Answers) {
    match update {
        HybridUxUpdate::PxpUpdate(PxpUpdate::Connecting | PxpUpdate::Authenticating | PxpUpdate::Connected) => {
            if !*connected {
                *connected = true;
                sink.emit("connected", "");
            }
        }
        HybridUxUpdate::PxpUpdate(PxpUpdate::ProximityCheck | PxpUpdate::Error(_)) => {}
        HybridUxUpdate::UvUpdate(update) => ux(update, sink, answers),
    }
}

/// A phone, found by the QR code it scans and by Bluetooth.
async fn phone(request: &Prepared, sink: &Sink, answers: &Answers) -> Result<String, &'static str> {
    if !libwebauthn::transport::ble::is_available().await {
        return Err("no-bluetooth");
    }
    let hint = match request {
        Prepared::Create(_) => QrCodeOperationHint::MakeCredential,
        Prepared::Get(_) => QrCodeOperationHint::GetAssertionRequest,
    };
    let mut device = PxpQrCodeDevice::new_transient(hint, PxpTransports::CloudAssistedOrLocal).map_err(|_| "failed")?;
    sink.emit("qr", &device.qr_code.to_string());
    let mut channel = device.channel(ChannelSettings::default()).await.map_err(|error| reason(&error))?;
    let mut updates = channel.get_ux_update_receiver();
    tokio::select! {
        result = over(&mut channel, request, sink, answers) => result,
        _ = async {
            let mut connected = false;
            while let Ok(update) = updates.recv().await {
                phone_ux(update, &mut connected, sink, answers);
            }
            std::future::pending::<()>().await
        } => Err("failed"),
    }
}
