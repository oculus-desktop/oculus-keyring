//! `/usr/libexec/oculus-keyring`
//!
//! * `auth`: PAM auth hook (`pam_exec expose_authtok`), the login password on stdin. Moves the login keyring to a
//!   TPM-sealed key, or notices that the password no longer opens it. Never makes a login fail.
//! * `session`: PAM session hook, for the apps' vaults: a password typed at sign-in counts once the session opens,
//!   for as long as the session lives.
//! * `skip-pam-oo7`: PAM session hook. Succeeds when oo7-daemon must get the TPM key instead of the password.
//! * `change`: run by System Settings after a password change, "old\0new" on stdin.
//! * `hold`: internal. Keeps the new secret for a few minutes for the "enter your old password" dialog.

use std::{
    ffi::{CStr, CString},
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

use oculus_keyring::{vault, *};
use zeroize::Zeroizing;

const RUN_DIR: &str = "/run/oculus-keyring";
const LOGIN_HELPER: &str = "/usr/libexec/oo7-daemon-login";
const HOLD_FOR: Duration = Duration::from_secs(300);

type SecretBytes = Zeroizing<Vec<u8>>;

struct Account {
    name: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn account(name: &str) -> Result<Account> {
    let c_name = CString::new(name)?;
    let mut buffer = vec![0 as libc::c_char; 16384];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let code = unsafe { libc::getpwnam_r(c_name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    if code != 0 || found.is_null() {
        return Err(format!("no account named {name}").into());
    }
    let home = unsafe { CStr::from_ptr(entry.pw_dir) }.to_str()?;
    Ok(Account { name: name.into(), uid: entry.pw_uid, gid: entry.pw_gid, home: home.into() })
}

fn check(code: libc::c_int) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Runs `f` with the user's effective ids, then returns to root.
fn as_user<T>(user: &Account, f: impl FnOnce() -> T) -> Result<T> {
    let name = CString::new(user.name.as_str())?;
    unsafe {
        check(libc::initgroups(name.as_ptr(), user.gid))?;
        check(libc::setegid(user.gid))?;
        check(libc::seteuid(user.uid))?;
    }
    let value = f();
    unsafe {
        check(libc::seteuid(0))?;
        check(libc::setegid(0))?;
        check(libc::setgroups(0, std::ptr::null()))?;
    }
    Ok(value)
}

fn become_user(user: &Account) -> Result<()> {
    let name = CString::new(user.name.as_str())?;
    unsafe {
        check(libc::initgroups(name.as_ptr(), user.gid))?;
        check(libc::setresgid(user.gid, user.gid, user.gid))?;
        check(libc::setresuid(user.uid, user.uid, user.uid))?;
    }
    Ok(())
}

fn run_dir(uid: u32) -> PathBuf {
    Path::new(RUN_DIR).join(uid.to_string())
}

fn set_state(uid: u32, state: &str) {
    if let Err(error) = write_private(&run_dir(uid).join("state"), state.as_bytes()) {
        eprintln!("oculus-keyring: cannot record state: {error}");
    }
}

/// Pipes `input` through a command and returns its output, or None if it failed.
fn filter(command: &mut Command, input: &[u8]) -> Option<SecretBytes> {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    child.stdin.take()?.write_all(input).ok()?;
    let output = child.wait_with_output().ok()?;
    output.status.success().then(|| Zeroizing::new(output.stdout))
}

fn systemd_creds(verb: &str, user: &str, input: &[u8]) -> Option<SecretBytes> {
    let mut command = Command::new("/usr/bin/systemd-creds");
    command.arg(verb).arg(format!("--uid={user}")).arg(format!("--name={CREDENTIAL}"));
    if verb == "encrypt" {
        command.arg("--with-key=host+tpm2");
    }
    filter(command.args(["-", "-"]), input)
}

fn has_tpm() -> bool {
    Command::new("/usr/bin/systemd-analyze")
        .args(["has-tpm2", "--quiet"])
        .status()
        .is_ok_and(|status| status.success())
}

fn random_key() -> Result<SecretBytes> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(raw.as_mut_slice()).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(raw.iter().flat_map(|byte| format!("{byte:02x}").into_bytes()).collect()))
}

fn read_stdin() -> Result<SecretBytes> {
    let mut input = Zeroizing::new(Vec::new());
    io::stdin().take(64 * 1024).read_to_end(&mut input)?;
    Ok(input)
}

async fn auth() -> Result<()> {
    let user = account(&std::env::var("PAM_USER")?)?;
    // System accounts, including the greeter's, have no keyring.
    if user.uid < 1000 || user.uid == 65534 {
        return Ok(());
    }
    let mut password = read_stdin()?;
    while password.last() == Some(&0) {
        password.pop();
    }
    // Before anything that may end here. A fingerprint or automatic sign-in types no password.
    if let Err(error) = vault::signing_in(Path::new(vault::DIR), user.uid, !password.is_empty()) {
        eprintln!("oculus-keyring: cannot note the sign-in: {error}");
    }
    if password.is_empty() {
        return Ok(());
    }
    // A running daemon (the user is already logged in) owns the files; leave them alone.
    if UnixStream::connect(format!("/run/user/{}/oo7-pam.sock", user.uid)).is_ok() {
        return Ok(());
    }

    let paths = Paths::for_home(&user.home);
    let tpm = has_tpm();
    // Only the TPM operations need root. Everything in the home is done as the user.
    let blob = as_user(&user, || fs::read(&paths.credential).ok())?;
    let existing = blob.as_ref().and_then(|blob| systemd_creds("decrypt", &user.name, blob));
    let unreadable = blob.is_some() && existing.is_none();
    let (key, sealed) = match existing {
        Some(key) => (Some(key), None),
        None if tpm => {
            let key = random_key()?;
            let sealed = systemd_creds("encrypt", &user.name, &key).ok_or("cannot seal a key with the TPM")?;
            (Some(key), Some(sealed))
        }
        None => (None, None),
    };

    fs::create_dir_all(run_dir(user.uid))?;
    fs::set_permissions(RUN_DIR, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(run_dir(user.uid), fs::Permissions::from_mode(0o700))?;
    std::os::unix::fs::chown(run_dir(user.uid), Some(user.uid), Some(user.gid))?;
    become_user(&user)?;
    let _ = fs::remove_file(run_dir(user.uid).join("sock"));

    let password_works = !matches!(open(&paths, &password).await?, Open::WrongSecret);
    if unreadable && !password_works {
        // The keyring was encrypted with a key this computer can no longer unseal. The user decides what happens.
        set_state(user.uid, "unreadable");
        let holds_key = key.is_some();
        let target = key.unwrap_or(password);
        return hold_in_background(user.uid, "unreadable", holds_key, &target, sealed.as_deref().map(Vec::as_slice));
    }
    match key {
        Some(key) => match provision(&paths, &password, &key, sealed.as_deref().map(Vec::as_slice)).await? {
            Provision::Ready => set_state(user.uid, "tpm"),
            Provision::WrongPassword => {
                set_state(user.uid, "mismatch");
                hold_in_background(user.uid, "mismatch", true, &key, None)?;
            }
        },
        None => {
            if unreadable {
                set_aside_credential(&paths)?;
            }
            if password_works {
                set_state(user.uid, "password");
            } else {
                set_state(user.uid, "mismatch");
                hold_in_background(user.uid, "mismatch", false, &password, None)?;
            }
        }
    }
    Ok(())
}

fn set_aside_credential(paths: &Paths) -> io::Result<()> {
    let mut name = paths.credential.clone().into_os_string();
    name.push(".old");
    fs::rename(&paths.credential, name)
}

/// Starts `hold` as a detached process and hands it the secret over a pipe.
fn hold_in_background(uid: u32, kind: &str, holds_key: bool, target: &[u8], sealed: Option<&[u8]>) -> Result<()> {
    let mut command = Command::new("/proc/self/exe");
    command
        .arg("hold")
        .arg(uid.to_string())
        .arg(kind)
        .arg(if holds_key { "key" } else { "password" })
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut stdin = command.spawn()?.stdin.take().ok_or("no pipe")?;
    stdin.write_all(&(target.len() as u32).to_le_bytes())?;
    stdin.write_all(target)?;
    stdin.write_all(sealed.unwrap_or_default())?;
    Ok(())
}

/// Gives oo7-daemon the new password the way pam_oo7 does at login: the daemon asks this helper when it starts.
fn start_login_helper(uid: u32, password: &[u8]) -> Result<()> {
    let mut child = Command::new(LOGIN_HELPER)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    child.stdin.take().ok_or("no pipe")?.write_all(password)?;
    std::thread::sleep(Duration::from_millis(200));
    Ok(())
}

struct Held {
    uid: u32,
    paths: Paths,
    unreadable: bool,
    holds_key: bool,
    target: SecretBytes,
    sealed: SecretBytes,
}

impl Held {
    /// Handles one request. Returns the reply and whether the work is finished.
    async fn handle(&self, command: &str, payload: &[u8]) -> Result<(&'static str, bool)> {
        match command {
            "unlock" if !self.unreadable => {
                match rekey(&self.paths, payload, &self.target, self.holds_key).await? {
                    Rekey::WrongSecret => return Ok(("wrong", false)),
                    Rekey::Done | Rekey::Missing => {}
                }
            }
            "reset" => {
                set_aside(&self.paths, self.unreadable)?;
                if self.unreadable && !self.sealed.is_empty() {
                    make_private_dir(self.paths.credential.parent().unwrap())?;
                    write_private(&self.paths.credential, &self.sealed)?;
                }
            }
            "dismiss" => return Ok(("ok", true)),
            _ => return Ok(("error", false)),
        }
        if self.holds_key {
            set_state(self.uid, "tpm");
        } else {
            start_login_helper(self.uid, &self.target)?;
            set_state(self.uid, "password");
        }
        Ok(("ok", true))
    }
}

async fn hold(args: &[String]) -> Result<()> {
    // Before the secret arrives: keep the user's other processes from reading this one's memory.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) })?;
    let [uid, kind, holds] = args else { return Err("usage: hold UID KIND key|password".into()) };
    let uid: u32 = uid.parse()?;

    let input = read_stdin()?;
    let length = u32::from_le_bytes(input.get(..4).ok_or("short input")?.try_into()?) as usize;
    let user_home = std::env::var("OCULUS_KEYRING_HOME").ok().map(PathBuf::from);
    let held = Held {
        uid,
        paths: Paths::for_home(&match user_home {
            Some(home) => home,
            None => home_of(uid)?,
        }),
        unreadable: kind == "unreadable",
        holds_key: holds == "key",
        target: Zeroizing::new(input.get(4..4 + length).ok_or("short input")?.to_vec()),
        sealed: Zeroizing::new(input[4 + length..].to_vec()),
    };

    let socket = run_dir(uid).join("sock");
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    // A later login replaces the socket with its own holder's, which must not be removed from under it
    let inode = fs::metadata(&socket)?.ino();
    let remove_own = || {
        if fs::metadata(&socket).is_ok_and(|current| current.ino() == inode) {
            let _ = fs::remove_file(&socket);
        }
    };

    let deadline = Instant::now() + HOLD_FOR;
    while Instant::now() < deadline {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        if peer_uid(&stream)? != uid {
            continue;
        }
        let mut request = Zeroizing::new(Vec::new());
        if (&mut stream).take(64 * 1024).read_to_end(&mut request).is_err() {
            continue;
        }
        let newline = request.iter().position(|&b| b == b'\n').unwrap_or(request.len());
        let command = String::from_utf8_lossy(&request[..newline]).into_owned();
        let payload = request.get(newline + 1..).unwrap_or_default();
        let (reply, finished) = held.handle(&command, payload).await.unwrap_or_else(|error| {
            eprintln!("oculus-keyring: {error}");
            ("error", false)
        });
        if finished {
            remove_own();
        }
        let _ = stream.write_all(reply.as_bytes());
        if finished {
            return Ok(());
        }
    }
    remove_own();
    Ok(())
}

fn home_of(uid: u32) -> Result<PathBuf> {
    let mut buffer = vec![0 as libc::c_char; 16384];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let code = unsafe { libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    if code != 0 || found.is_null() {
        return Err(format!("no account with uid {uid}").into());
    }
    Ok(unsafe { CStr::from_ptr(entry.pw_dir) }.to_str()?.into())
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    check(unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    })?;
    Ok(credentials.uid)
}

fn session() -> Result<()> {
    // The mark is only good while its session lives, so closing has nothing to do
    if std::env::var("PAM_TYPE")? != "open_session" {
        return Ok(());
    }
    let user = account(&std::env::var("PAM_USER")?)?;
    // From pam_systemd, which runs before this
    let id = std::env::var("XDG_SESSION_ID").unwrap_or_default();
    vault::session_opened(Path::new(vault::DIR), user.uid, &id)?;
    Ok(())
}

fn skip_pam_oo7() -> Result<bool> {
    let user = account(&std::env::var("PAM_USER")?)?;
    let path = run_dir(user.uid).join("state");
    // The directory belongs to the user, so look into it as the user.
    become_user(&user)?;
    let mut state = String::new();
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path);
    if let Ok(file) = file {
        file.take(32).read_to_string(&mut state)?;
    }
    Ok(state == "tpm")
}

async fn change() -> Result<()> {
    let input = read_stdin()?;
    let mut fields = input.split(|&b| b == 0);
    let (Some(old), Some(new)) = (fields.next(), fields.next()) else {
        return Err("expected old and new password".into());
    };
    let paths = Paths::for_home(Path::new(&std::env::var("HOME")?));
    // A TPM keyring does not follow the password.
    if paths.credential.exists() || !paths.keyring().exists() {
        return Ok(());
    }
    if rekey(&paths, old, new, false).await? == Rekey::Done {
        start_login_helper(unsafe { libc::getuid() }, new)?;
        Command::new("/usr/bin/systemctl").args(["--user", "restart", "oo7-daemon.service"]).status()?;
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("auth") => auth().await,
        Some("hold") => hold(&args[1..]).await,
        Some("change") => change().await,
        Some("session") => session(),
        Some("skip-pam-oo7") => {
            return if skip_pam_oo7().unwrap_or(false) { ExitCode::SUCCESS } else { ExitCode::FAILURE };
        }
        _ => Err("usage: oculus-keyring auth|session|skip-pam-oo7|change".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oculus-keyring: {error}");
            ExitCode::FAILURE
        }
    }
}
