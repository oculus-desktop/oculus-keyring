//! Against a software TPM (`swtpm`), with a script standing in for `pkcheck`.

use std::{
    io::Write as _,
    net::TcpListener,
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, net::UnixStream},
    },
    process::Child,
};

use super::*;

struct SoftwareTpm {
    child: Child,
    _state: tempfile::TempDir,
}

impl Drop for SoftwareTpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A software TPM for one test, which the TPM tools are pointed at until it is dropped. One at a time, since that is
/// said in the environment. `None` where swtpm is not installed.
fn software_tpm() -> Option<(SoftwareTpm, std::sync::MutexGuard<'static, ()>)> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let lock = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = tempfile::tempdir().unwrap();
    // The control channel is the port after the command one
    let port = (0..50)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port())
        .find(|port| port.checked_add(1).is_some_and(|next| TcpListener::bind(("127.0.0.1", next)).is_ok()))?;
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg(format!("--tpmstate=dir={}", state.path().display()))
        .arg(format!("--server=type=tcp,port={port},bindaddr=127.0.0.1"))
        .arg(format!("--ctrl=type=tcp,port={},bindaddr=127.0.0.1", port + 1))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let tpm = SoftwareTpm { child, _state: state };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // SAFETY: only the tests holding the lock start TPM tools, which are what read this
    unsafe { std::env::set_var("TPM2TOOLS_TCTI", format!("swtpm:host=127.0.0.1,port={port}")) };
    Some((tpm, lock))
}

struct Fixture {
    folder: tempfile::TempDir,
    service: Service,
    _ours: UnixStream,
    theirs: Option<UnixStream>,
}

/// A service whose PolicyKit check runs `check`, a shell script.
fn fixture(check: &str) -> Fixture {
    let folder = tempfile::tempdir().unwrap();
    let script = folder.path().join("pkcheck");
    let log = folder.path().join("asked");
    fs::write(&script, format!("echo \"$@\" >> {}\n{check}\n", log.display())).unwrap();
    let (ours, theirs) = UnixStream::pair().unwrap();
    let service = Service {
        state: folder.path().join("state"),
        runtime: folder.path().to_owned(),
        check: vec!["/bin/sh".into(), script.into()],
        connection: ours.as_raw_fd(),
        has_tpm: || true,
    };
    Fixture { folder, service, _ours: ours, theirs: Some(theirs) }
}

fn me() -> Peer {
    Peer { uid: 1000, pid: std::process::id() as i32 }
}

fn request(fields: &[&str]) -> Vec<u8> {
    fields.join("\0").into_bytes()
}

fn create(fixture: &Fixture, site: &str) -> Vec<String> {
    let answer = fixture.service.handle(&request(&["create", site]), &me());
    let fields: Vec<String> = answer.split('\0').map(str::to_owned).collect();
    assert_eq!(fields[0], "ok", "{answer}");
    fields
}

#[test]
fn a_key_signs_for_its_site_only() {
    let Some(_tpm) = software_tpm() else {
        eprintln!("no swtpm: skipped");
        return;
    };
    let fixture = fixture("exit 0");
    let key = create(&fixture, "example.com");
    let digest = [7u8; 32];

    let answer = fixture.service.handle(&request(&["sign", "example.com", &key[1], &key[2], &encode(&digest)]), &me());
    let signature = decode(answer.strip_prefix("ok\0").unwrap_or_else(|| panic!("{answer}"))).unwrap();
    let file = |name: &str, contents: &[u8]| {
        let path = fixture.folder.path().join(name);
        fs::write(&path, contents).unwrap();
        path
    };
    let verified = Command::new("/usr/bin/openssl")
        .args(["pkeyutl", "-verify", "-pubin", "-keyform", "der", "-inkey"])
        .arg(file("key.der", &decode(&key[3]).unwrap()))
        .arg("-sigfile")
        .arg(file("signature", &signature))
        .arg("-in")
        .arg(file("digest", &digest))
        .output()
        .unwrap();
    assert!(verified.status.success(), "{}", String::from_utf8_lossy(&verified.stderr));

    // Another site, another user, another computer's secret
    let other_site = request(&["sign", "example.org", &key[1], &key[2], &encode(&digest)]);
    assert_eq!(fixture.service.handle(&other_site, &me()), "unusable");
    let same = request(&["sign", "example.com", &key[1], &key[2], &encode(&digest)]);
    assert_eq!(fixture.service.handle(&same, &Peer { uid: 1001, ..me() }), "unusable");
    fs::write(fixture.service.state.join("secret"), [1u8; 32]).unwrap();
    assert_eq!(fixture.service.handle(&same, &me()), "unusable");

    // The prompt names the site and asks about this process
    let asked = fs::read_to_string(fixture.folder.path().join("asked")).unwrap();
    assert!(asked.starts_with("--action-id com.oculusdesktop.passkey.create --process "), "{asked}");
    assert!(asked.contains(&format!("{},", std::process::id())), "{asked}");
    assert!(asked.contains("--action-id com.oculusdesktop.passkey.use"), "{asked}");
    assert!(asked.contains("--detail site example.org"), "{asked}");
}

#[test]
fn a_key_that_is_not_this_tpms_is_unusable_or_an_error() {
    let Some(_tpm) = software_tpm() else {
        return;
    };
    let fixture = fixture("exit 0");
    let key = create(&fixture, "example.com");
    let mut private = decode(&key[2]).unwrap();
    let last = private.len() - 1;
    private[last] ^= 1;
    let damaged = request(&["sign", "example.com", &key[1], &encode(&private), &encode(&[0; 32])]);
    assert_eq!(fixture.service.handle(&damaged, &me()), "unusable");
}

#[test]
fn refusing_the_prompt_refuses() {
    let fixture = fixture("exit 1");
    assert_eq!(fixture.service.handle(&request(&["create", "example.com"]), &me()), "denied");
    let sign = request(&["sign", "example.com", "00", "00", &"0".repeat(64)]);
    assert_eq!(fixture.service.handle(&sign, &me()), "denied");
    assert!(!fixture.service.state.exists());
}

#[test]
fn closing_the_connection_closes_the_prompt() {
    let mut fixture = fixture("exec sleep 30");
    let theirs = fixture.theirs.take().unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(theirs);
    });
    let start = std::time::Instant::now();
    assert_eq!(fixture.service.handle(&request(&["create", "example.com"]), &me()), "denied");
    assert!(start.elapsed() < Duration::from_secs(10));
    closer.join().unwrap();
}

#[test]
fn finishing_the_request_is_not_closing() {
    let mut fixture = fixture("sleep 0.5; exit 1");
    let mut theirs = fixture.theirs.take().unwrap();
    theirs.write_all(b"create\0example.com").unwrap();
    theirs.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(!hung_up(fixture.service.connection));
    assert_eq!(read_request(&fixture._ours).unwrap(), request(&["create", "example.com"]));
    let start = std::time::Instant::now();
    assert_eq!(fixture.service.handle(&request(&["create", "example.com"]), &me()), "denied");
    assert!(start.elapsed() >= Duration::from_millis(400));
}

#[test]
fn pkcheck_cannot_write_to_the_connection() {
    let fixture = fixture("test \"$(readlink /proc/$$/fd/0)\" = /dev/null && test \"$(readlink /proc/$$/fd/1)\" = /dev/null || exit 0; exit 1");
    assert_eq!(fixture.service.handle(&request(&["create", "example.com"]), &me()), "denied");
}

#[test]
fn bad_requests_ask_nothing() {
    let fixture = fixture("exit 0");
    for bad in [
        &["create"][..],
        &["create", "Example.com"],
        &["create", "example.com\nClick yes"],
        &["create", ".com"],
        &["create", ""],
        &["create", "example.com", "more"],
        &["sign", "example.com", "0", "00", "00"],
        &["sign", "example.com", "zz", "00", "00"],
        &["sign", "example.com", "00", "00", "00"],
        &["delete", "example.com"],
    ] {
        assert_eq!(fixture.service.handle(&request(bad), &me()), "error", "{bad:?}");
    }
    assert_eq!(fixture.service.handle(&[0xff], &me()), "error");
    for uid in [0, 999, 65534] {
        assert_eq!(fixture.service.handle(&request(&["create", "example.com"]), &Peer { uid, ..me() }), "error");
    }
    assert!(!fixture.folder.path().join("asked").exists());
}

#[test]
fn without_a_tpm() {
    let mut fixture = fixture("exit 0");
    assert_eq!(fixture.service.handle(b"status", &me()), "ok\0yes");
    fixture.service.has_tpm = || false;
    assert_eq!(fixture.service.handle(b"status", &me()), "ok\0no");
    assert_eq!(fixture.service.handle(&request(&["create", "example.com"]), &me()), "unavailable");
}

#[test]
fn the_secret_is_made_once_and_checked() {
    let fixture = fixture("exit 0");
    let first = fixture.service.secret().unwrap();
    assert_eq!(*fixture.service.secret().unwrap(), *first);
    let mode = fs::metadata(fixture.service.state.join("secret")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(fs::read_dir(&fixture.service.state).unwrap().count(), 1);
    fs::write(fixture.service.state.join("secret"), b"short").unwrap();
    assert!(fixture.service.secret().is_err());
}
