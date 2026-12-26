//! A C interface over libwebauthn (`oculus-webauthn.h`). Each ceremony runs on its own thread and reports through one
//! callback; the answers to its questions come in from the caller's thread.

mod ceremony;
#[cfg(test)]
mod tests;

use std::{
    ffi::{c_char, c_int, c_uint, c_void, CStr, CString},
    sync::Arc,
};

use tokio::sync::Notify;

pub use ceremony::{Answers, Keys, Request, Sink};

pub type Callback = unsafe extern "C" fn(kind: *const c_char, detail: *const c_char, data: *mut c_void);

pub struct Ceremony {
    answers: Arc<Answers>,
    cancelled: Arc<Notify>,
}

/// Starts a ceremony with the security keys `keys` finds.
pub fn start(keys: Keys, request: Request, sink: Sink) -> Ceremony {
    let answers = Arc::new(Answers::default());
    let cancelled = Arc::new(Notify::new());
    let (held, cancel) = (answers.clone(), cancelled.clone());
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        match runtime {
            Ok(runtime) => runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancel.notified() => {}
                    result = ceremony::run(&keys, &request, &sink, &held) => match result {
                        Ok(response) => sink.emit("credential", &response),
                        Err(reason) => sink.emit("error", reason),
                    },
                }
            }),
            Err(_) => sink.emit("error", "failed"),
        }
        sink.emit("done", "");
    });
    Ceremony { answers, cancelled }
}

impl Ceremony {
    pub fn send_pin(&self, pin: &str) {
        self.answers.send_pin(pin);
    }

    pub fn choose(&self, index: usize) {
        self.answers.choose(index);
    }

    pub fn cancel(&self) {
        // Stored until the ceremony looks, so that cancelling at once works too
        self.cancelled.notify_one();
    }
}

unsafe fn text(s: *const c_char) -> String {
    if s.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(s) }.to_string_lossy().into_owned()
}

/// # Safety
/// The strings are NUL-terminated, and `callback` may be called with `data` until the "done" event.
#[no_mangle]
pub unsafe extern "C" fn oculus_webauthn_new(
    phone: c_int,
    create: c_int,
    origin: *const c_char,
    json: *const c_char,
    callback: Callback,
    data: *mut c_void,
) -> *mut Ceremony {
    let request = Request { phone: phone != 0, create: create != 0, origin: unsafe { text(origin) }, json: unsafe { text(json) } };
    let data = data as usize;
    let sink = Sink::new(move |kind: &str, detail: &str| {
        let kind = CString::new(kind).unwrap_or_default();
        let detail = CString::new(detail).unwrap_or_default();
        unsafe { callback(kind.as_ptr(), detail.as_ptr(), data as *mut c_void) }
    });
    Box::into_raw(Box::new(start(Keys::Plugged, request, sink)))
}

/// # Safety
/// `ceremony` came from oculus_webauthn_new and was not freed; `pin` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn oculus_webauthn_send_pin(ceremony: *mut Ceremony, pin: *const c_char) {
    unsafe { (*ceremony).send_pin(&text(pin)) }
}

/// # Safety
/// `ceremony` came from oculus_webauthn_new and was not freed.
#[no_mangle]
pub unsafe extern "C" fn oculus_webauthn_choose(ceremony: *mut Ceremony, index: c_uint) {
    unsafe { (*ceremony).choose(index as usize) }
}

/// # Safety
/// As oculus_webauthn_choose.
#[no_mangle]
pub unsafe extern "C" fn oculus_webauthn_cancel(ceremony: *mut Ceremony) {
    unsafe { (*ceremony).cancel() }
}

/// # Safety
/// As oculus_webauthn_choose; the pointer is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn oculus_webauthn_free(ceremony: *mut Ceremony) {
    drop(unsafe { Box::from_raw(ceremony) });
}

#[no_mangle]
pub extern "C" fn oculus_webauthn_has_bluetooth() -> c_int {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.map(|runtime| c_int::from(runtime.block_on(libwebauthn::transport::ble::is_available()))).unwrap_or(0)
}
