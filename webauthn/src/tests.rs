//! Ceremonies against a security key made of software, plugged in through the library's `virt` hook.

use std::{
    collections::BTreeMap,
    ffi::{c_char, c_void, CStr},
    sync::{
        mpsc::{channel, Receiver, Sender},
        Arc, Mutex,
    },
    time::Duration,
};

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use libwebauthn::transport::hid::{
    framing::{HidCommand, HidMessage},
    virtual_device, HidDevice, HidPipeBackend,
};
use p256::{elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};
use serde_cbor_2::Value;
use sha2::{Digest, Sha256};

use crate::*;

#[derive(Debug, Default)]
struct State {
    pin: Option<String>,
    /// Whether it can have a PIN at all
    supports_pin: bool,
    /// Credential id and user handle, in the order they were made
    credentials: Vec<(Vec<u8>, Vec<u8>, String)>,
    /// Those still to be given out after GetAssertion
    remaining: Vec<usize>,
    /// Whether the person touches this one when asked to pick a key
    ignored: bool,
}

#[derive(Debug, Clone)]
struct FakeKey {
    state: Arc<Mutex<State>>,
    agreement: Arc<SecretKey>,
    reply: Option<(u32, HidCommand, Vec<u8>)>,
}

const TOKEN: [u8; 32] = [7; 32];

fn map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(entries.into_iter().collect::<BTreeMap<_, _>>())
}

fn int(i: i128) -> Value {
    Value::Integer(i)
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn field<'a>(value: &'a Value, key: &Value) -> Option<&'a Value> {
    match value {
        Value::Map(entries) => entries.get(key),
        _ => None,
    }
}

fn blob(value: Option<&Value>) -> Vec<u8> {
    match value {
        Some(Value::Bytes(bytes)) => bytes.clone(),
        _ => Vec::new(),
    }
}

fn word(value: Option<&Value>) -> String {
    match value {
        Some(Value::Text(text)) => text.clone(),
        _ => String::new(),
    }
}

impl FakeKey {
    fn new(state: State) -> Self {
        let agreement = SecretKey::from_slice(&[3; 32]).expect("a scalar");
        Self { state: Arc::new(Mutex::new(state)), agreement: Arc::new(agreement), reply: None }
    }

    fn device(&self) -> HidDevice {
        virtual_device(self.clone())
    }

    fn shared(&self, request: &Value) -> Vec<u8> {
        let theirs = field(request, &int(3)).expect("a key agreement");
        let mut point = vec![4];
        point.extend(blob(field(theirs, &int(-2))));
        point.extend(blob(field(theirs, &int(-3))));
        let theirs = PublicKey::from_sec1_bytes(&point).expect("a point");
        let secret = p256::ecdh::diffie_hellman(self.agreement.to_nonzero_scalar(), theirs.as_affine());
        Sha256::digest(secret.raw_secret_bytes()).to_vec()
    }

    fn client_pin(&self, request: &Value) -> Result<Value, u8> {
        let mut state = self.state.lock().unwrap();
        let sub = match field(request, &int(2)) {
            Some(Value::Integer(sub)) => *sub,
            _ => return Err(0x02),
        };
        let zero = [0u8; 16];
        let decrypt = |shared: &[u8], data: Vec<u8>| {
            cbc::Decryptor::<aes::Aes256>::new_from_slices(shared, &zero)
                .expect("a key")
                .decrypt_padded_vec_mut::<NoPadding>(&data)
                .expect("whole blocks")
        };
        match sub {
            1 => Ok(map(vec![(int(3), int(8))])),
            2 => {
                let point = self.agreement.public_key().to_encoded_point(false);
                let cose = map(vec![
                    (int(1), int(2)),
                    (int(3), int(-25)),
                    (int(-1), int(1)),
                    (int(-2), bytes(point.x().expect("x"))),
                    (int(-3), bytes(point.y().expect("y"))),
                ]);
                Ok(map(vec![(int(1), cose)]))
            }
            3 => {
                let shared = self.shared(request);
                let pin = decrypt(&shared, blob(field(request, &int(5))));
                let pin: Vec<u8> = pin.into_iter().take_while(|byte| *byte != 0).collect();
                state.pin = Some(String::from_utf8(pin).map_err(|_| 0x37)?);
                Ok(map(vec![]))
            }
            5 | 9 => {
                let shared = self.shared(request);
                let hash = decrypt(&shared, blob(field(request, &int(6))));
                let pin = state.pin.as_ref().ok_or(0x35)?;
                if hash != Sha256::digest(pin.as_bytes())[..16] {
                    return Err(0x31);
                }
                let token = cbc::Encryptor::<aes::Aes256>::new_from_slices(&shared, &zero)
                    .expect("a key")
                    .encrypt_padded_vec_mut::<NoPadding>(&TOKEN);
                Ok(map(vec![(int(2), bytes(&token))]))
            }
            _ => Err(0x3e),
        }
    }

    fn auth_data(&self, rp: &str, credential: Option<&[u8]>) -> Vec<u8> {
        let mut data = Sha256::digest(rp.as_bytes()).to_vec();
        data.push(if credential.is_some() { 0x45 } else { 0x05 });
        data.extend(1u32.to_be_bytes());
        if let Some(id) = credential {
            data.extend([0; 16]);
            data.extend((id.len() as u16).to_be_bytes());
            data.extend(id);
            let point = self.agreement.public_key().to_encoded_point(false);
            let cose = map(vec![
                (int(1), int(2)),
                (int(3), int(-7)),
                (int(-1), int(1)),
                (int(-2), bytes(point.x().expect("x"))),
                (int(-3), bytes(point.y().expect("y"))),
            ]);
            data.extend(serde_cbor_2::to_vec(&cose).expect("cbor"));
        }
        data
    }

    fn listed(state: &State, list: Option<&Value>) -> Vec<usize> {
        let wanted: Vec<Vec<u8>> = match list {
            Some(Value::Array(items)) => items.iter().map(|item| blob(field(item, &text("id")))).collect(),
            _ => Vec::new(),
        };
        (0..state.credentials.len())
            .filter(|i| wanted.is_empty() || wanted.contains(&state.credentials[*i].0))
            .collect()
    }

    fn make_credential(&self, request: &Value) -> Result<Value, u8> {
        let mut state = self.state.lock().unwrap();
        let excluded = field(request, &int(5));
        if matches!(excluded, Some(Value::Array(list)) if !list.is_empty()) && !Self::listed(&state, excluded).is_empty() {
            return Err(0x19);
        }
        let rp = word(field(field(request, &int(2)).ok_or(0x14)?, &text("id")));
        let user = field(request, &int(3)).ok_or(0x14)?;
        let id = vec![state.credentials.len() as u8 + 1; 16];
        state.credentials.push((id.clone(), blob(field(user, &text("id"))), word(field(user, &text("name")))));
        Ok(map(vec![
            (int(1), text("none")),
            (int(2), bytes(&self.auth_data(&rp, Some(&id)))),
            (int(3), map(vec![])),
        ]))
    }

    fn assertion(&self, state: &State, index: usize, rp: &str, count: usize) -> Value {
        let (id, user, name) = &state.credentials[index];
        let mut entries = vec![
            (int(1), map(vec![(text("type"), text("public-key")), (text("id"), bytes(id))])),
            (int(2), bytes(&self.auth_data(rp, None))),
            (int(3), bytes(&[0x30; 70])),
            (int(4), map(vec![(text("id"), bytes(user)), (text("name"), text(name)), (text("displayName"), text(name))])),
        ];
        if count > 1 {
            entries.push((int(5), int(count as i128)));
        }
        map(entries)
    }

    fn answer(&self, payload: &[u8], rp_of_last: &mut String) -> Result<Value, u8> {
        let request = if payload.len() > 1 {
            serde_cbor_2::from_slice(&payload[1..]).map_err(|_| 0x12)?
        } else {
            map(vec![])
        };
        match payload.first() {
            Some(0x04) => {
                let state = self.state.lock().unwrap();
                let mut options = vec![(text("rk"), Value::Bool(true)), (text("up"), Value::Bool(true))];
                if state.supports_pin {
                    options.push((text("clientPin"), Value::Bool(state.pin.is_some())));
                }
                Ok(map(vec![
                    (int(1), Value::Array(vec![text("FIDO_2_0"), text("FIDO_2_1")])),
                    (int(3), bytes(&[0; 16])),
                    (int(4), map(options)),
                    (int(6), Value::Array(vec![int(1)])),
                ]))
            }
            Some(0x06) => self.client_pin(&request),
            Some(0x01) => self.make_credential(&request),
            Some(0x02) => {
                let mut state = self.state.lock().unwrap();
                let rp = word(field(&request, &int(1)));
                let found = Self::listed(&state, field(&request, &int(3)));
                let (first, rest) = found.split_first().ok_or(0x2e)?;
                state.remaining = rest.to_vec();
                *rp_of_last = rp.clone();
                Ok(self.assertion(&state, *first, &rp, found.len()))
            }
            Some(0x08) => {
                let mut state = self.state.lock().unwrap();
                if state.remaining.is_empty() {
                    return Err(0x30);
                }
                let next = state.remaining.remove(0);
                Ok(self.assertion(&state, next, rp_of_last, 1))
            }
            Some(0x0b) => {
                if self.state.lock().unwrap().ignored {
                    // Never touched: it gives up first, and the other key still wins
                    return Err(0x27);
                }
                Ok(map(vec![]))
            }
            _ => Err(0x01),
        }
    }
}

thread_local!(static RP: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) });

impl HidPipeBackend for FakeKey {
    fn send(&mut self, msg: &HidMessage) {
        let payload = match msg.cmd {
            HidCommand::Init => {
                let mut reply = msg.payload.clone();
                reply.extend(1u32.to_be_bytes());
                // Protocol 2, version 1.0.0, speaks CBOR
                reply.extend([2, 1, 0, 0, 0x04]);
                reply
            }
            HidCommand::Cbor => RP.with_borrow_mut(|rp| match self.answer(&msg.payload, rp) {
                Ok(value) => {
                    let mut reply = vec![0];
                    reply.extend(serde_cbor_2::to_vec(&value).expect("cbor"));
                    reply
                }
                Err(status) => vec![status],
            }),
            _ => return,
        };
        self.reply = Some((msg.cid, msg.cmd, payload));
    }

    fn recv(&mut self) -> HidMessage {
        let (cid, cmd, payload) = self.reply.take().expect("a request was sent");
        HidMessage::new(cid, cmd, &payload)
    }
}

/// The keys plugged in, which a test may add to while a ceremony runs.
#[derive(Clone, Default)]
struct Plugged(Arc<Mutex<Vec<FakeKey>>>);

impl Plugged {
    fn with(keys: &[&FakeKey]) -> Self {
        Self(Arc::new(Mutex::new(keys.iter().map(|key| (*key).clone()).collect())))
    }

    fn keys(&self) -> Keys {
        let held = self.0.clone();
        Keys::Given(Box::new(move || held.lock().unwrap().iter().map(FakeKey::device).collect()))
    }
}

struct Running {
    ceremony: Ceremony,
    events: Receiver<(String, String)>,
}

impl Running {
    fn next(&self) -> (String, String) {
        self.events.recv_timeout(Duration::from_secs(20)).expect("an event")
    }

    /// The next event but the touches, which a key may ask for more than once.
    fn after_touches(&self) -> (String, String) {
        loop {
            let event = self.next();
            if event.0 != "touch" {
                return event;
            }
        }
    }

    fn expect(&self, kind: &str) -> String {
        let (got, detail) = self.after_touches();
        assert_eq!(got, kind, "{detail}");
        detail
    }

    fn fails(&self, reason: &str) {
        assert_eq!(self.expect("error"), reason);
        self.expect("done");
    }
}

fn sink() -> (Sink, Receiver<(String, String)>) {
    let (sender, events): (Sender<(String, String)>, _) = channel();
    let sender = Mutex::new(sender);
    let sink = Sink::new(move |kind: &str, detail: &str| {
        let _ = sender.lock().unwrap().send((kind.into(), detail.into()));
    });
    (sink, events)
}

fn run(keys: &Plugged, create: bool, origin: &str, json: String) -> Running {
    let (sink, events) = sink();
    let request = Request { phone: false, create, origin: origin.into(), json };
    Running { ceremony: start(keys.keys(), request, sink), events }
}

fn registration(user: &str, verification: &str, exclude: &str) -> String {
    format!(
        r#"{{"rp":{{"id":"example.org","name":"Example"}},"user":{{"id":"{user}","name":"{user}@example.org","displayName":"A"}},
        "challenge":"MTIzNDU2NzgxMjM0NTY3ODEyMzQ1Njc4","pubKeyCredParams":[{{"type":"public-key","alg":-7}}],
        "excludeCredentials":[{exclude}],"authenticatorSelection":{{"userVerification":"{verification}"}},
        "timeout":60000,"attestation":"none"}}"#
    )
}

fn sign_in() -> String {
    r#"{"rpId":"example.org","challenge":"MTIzNDU2NzgxMjM0NTY3ODEyMzQ1Njc4","userVerification":"discouraged","timeout":60000}"#
        .into()
}

fn register(keys: &Plugged, user: &str) -> String {
    let running = run(keys, true, "https://example.org", registration(user, "discouraged", ""));
    let response = running.expect("credential");
    running.expect("done");
    response
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).expect("JSON")
}

#[test]
fn registers_and_signs_in() {
    let key = FakeKey::new(State::default());
    let keys = Plugged::with(&[&key]);
    let response = json(&register(&keys, "YWxpY2U"));
    assert_eq!(response["type"], "public-key");
    assert!(response["response"]["attestationObject"].is_string());

    let running = run(&keys, false, "https://example.org", sign_in());
    let signed = json(&running.expect("credential"));
    running.expect("done");
    assert_eq!(signed["id"], response["id"]);
    assert_eq!(signed["response"]["userHandle"], "YWxpY2U");
}

#[test]
fn asks_which_account() {
    let key = FakeKey::new(State::default());
    let keys = Plugged::with(&[&key]);
    register(&keys, "YWxpY2U");
    register(&keys, "Ym9i");

    let running = run(&keys, false, "https://example.org", sign_in());
    let accounts = json(&running.expect("accounts"));
    assert_eq!(accounts.as_array().map(Vec::len), Some(2));
    assert_eq!(accounts[1]["name"], "Ym9i@example.org");
    running.ceremony.choose(1);
    assert_eq!(json(&running.expect("credential"))["response"]["userHandle"], "Ym9i");
    running.expect("done");
}

#[test]
fn says_why_a_key_refuses() {
    let key = FakeKey::new(State::default());
    let keys = Plugged::with(&[&key]);
    run(&keys, false, "https://example.org", sign_in()).fails("no-credentials");

    let made = json(&register(&keys, "YWxpY2U"));
    let exclude = format!(r#"{{"type":"public-key","id":{}}}"#, made["id"]);
    run(&keys, true, "https://example.org", registration("YWxpY2U", "discouraged", &exclude)).fails("excluded");
}

#[test]
fn asks_again_after_a_wrong_pin() {
    let key = FakeKey::new(State { supports_pin: true, pin: Some("1234".into()), ..State::default() });
    let keys = Plugged::with(&[&key]);
    let running = run(&keys, true, "https://example.org", registration("YWxpY2U", "required", ""));
    running.expect("pin");
    running.ceremony.send_pin("0000");
    running.expect("pin");
    running.ceremony.send_pin("1234");
    running.expect("credential");
    running.expect("done");
    // Nothing is waiting for one now
    running.ceremony.send_pin("1234");
}

#[test]
fn sets_a_pin_where_one_is_needed() {
    let key = FakeKey::new(State { supports_pin: true, ..State::default() });
    let keys = Plugged::with(&[&key]);
    let running = run(&keys, true, "https://example.org", registration("YWxpY2U", "required", ""));
    running.expect("pin-not-set");
    running.ceremony.send_pin("246810");
    // The new PIN may be asked for right away
    let mut event = running.after_touches();
    if event.0 == "pin" {
        running.ceremony.send_pin("246810");
        event = running.after_touches();
    }
    assert_eq!(event.0, "credential", "{}", event.1);
    assert_eq!(key.state.lock().unwrap().pin.as_deref(), Some("246810"));
}

#[test]
fn takes_the_key_that_is_touched() {
    let ignored = FakeKey::new(State { ignored: true, ..State::default() });
    let touched = FakeKey::new(State::default());
    let keys = Plugged::with(&[&ignored, &touched]);
    let running = run(&keys, true, "https://example.org", registration("YWxpY2U", "discouraged", ""));
    running.expect("select");
    running.expect("credential");
    running.expect("done");
    assert_eq!(touched.state.lock().unwrap().credentials.len(), 1);
    assert!(ignored.state.lock().unwrap().credentials.is_empty());
}

#[test]
fn waits_for_a_key_to_be_inserted() {
    let keys = Plugged::default();
    let running = run(&keys, true, "https://example.org", registration("YWxpY2U", "discouraged", ""));
    running.expect("insert");
    keys.0.lock().unwrap().push(FakeKey::new(State::default()));
    running.expect("credential");
    running.expect("done");
}

#[test]
fn stops_when_cancelled() {
    let keys = Plugged::default();
    let running = run(&keys, true, "https://example.org", registration("YWxpY2U", "discouraged", ""));
    running.expect("insert");
    running.ceremony.cancel();
    running.expect("done");

    // And before it has begun
    let running = run(&keys, false, "https://example.org", sign_in());
    running.ceremony.cancel();
    let mut kinds = vec![running.next().0];
    while kinds.last().map(String::as_str) != Some("done") {
        kinds.push(running.next().0);
    }
    assert!(!kinds.contains(&"credential".to_string()));
}

#[test]
fn refuses_what_the_page_may_not_ask() {
    let keys = Plugged::default();
    run(&keys, false, "https://evil.test", sign_in()).fails("security");
    run(&keys, false, "not an origin", sign_in()).fails("security");
    run(&keys, true, "https://example.org", "{}".into()).fails("type");
    run(&keys, false, "https://example.org", "nonsense".into()).fails("type");
}

#[test]
fn a_phone_needs_bluetooth() {
    let (sink, events) = sink();
    let request =
        Request { phone: true, create: true, origin: "https://example.org".into(), json: registration("YWxpY2U", "preferred", "") };
    let running = Running { ceremony: start(Keys::Plugged, request, sink), events };
    if oculus_webauthn_has_bluetooth() == 0 {
        running.fails("no-bluetooth");
    } else {
        assert!(running.expect("qr").starts_with("FIDO:/"));
        running.ceremony.cancel();
        running.expect("done");
    }
}

unsafe extern "C" fn collect(kind: *const c_char, _detail: *const c_char, data: *mut c_void) {
    let sender = unsafe { &*(data as *const Sender<String>) };
    let _ = sender.send(unsafe { CStr::from_ptr(kind) }.to_string_lossy().into_owned());
}

#[test]
fn works_from_c() {
    let (sender, events) = channel::<String>();
    // Never dropped: the ceremony's thread can still be inside the callback, sending "done", when it arrives here
    let sender: &'static Sender<String> = Box::leak(Box::new(sender));
    let origin = c"https://example.org";
    let json = std::ffi::CString::new(registration("YWxpY2U", "discouraged", "")).unwrap();
    unsafe {
        let data = sender as *const _ as *mut c_void;
        let ceremony = oculus_webauthn_new(0, 1, origin.as_ptr(), json.as_ptr(), collect, data);
        // Whatever keys this computer has, cancelling ends it
        oculus_webauthn_send_pin(ceremony, std::ptr::null());
        oculus_webauthn_choose(ceremony, 0);
        oculus_webauthn_cancel(ceremony);
        while events.recv_timeout(Duration::from_secs(20)).expect("an event") != "done" {}
        oculus_webauthn_free(ceremony);
    }
}

#[test]
fn keeps_the_qr_code_up_until_a_phone_is_found() {
    use crate::ceremony::phone_ux;
    use libwebauthn::{
        transport::hybrid::channel::{HybridUxUpdate, PxpUpdate},
        UvUpdate,
    };

    let (sink, events) = sink();
    let answers = Answers::default();
    let mut connected = false;
    let mut told = |update| {
        phone_ux(update, &mut connected, &sink, &answers);
        events.try_iter().map(|(kind, _)| kind).collect::<Vec<_>>()
    };

    // Said as soon as the QR code is shown, before anyone scanned it
    assert!(told(HybridUxUpdate::PxpUpdate(PxpUpdate::ProximityCheck)).is_empty());
    assert_eq!(told(HybridUxUpdate::PxpUpdate(PxpUpdate::Connecting)), ["connected"]);
    assert!(told(HybridUxUpdate::PxpUpdate(PxpUpdate::Authenticating)).is_empty());
    assert!(told(HybridUxUpdate::PxpUpdate(PxpUpdate::Connected)).is_empty());
    assert_eq!(told(HybridUxUpdate::UvUpdate(UvUpdate::PresenceRequired)), ["touch"]);
}
