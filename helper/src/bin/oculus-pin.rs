//! `/usr/libexec/oculus-pin`: PIN sign-in. One connection to `oculus-pin.socket` starts one instance, with the
//! connection as stdin and stdout.
//!
//! The PIN authorises a decryption key inside the TPM, and the account password is encrypted to that key.
//! `pam_oculus_pin.so`, used by the login screen and lock screen only, turns a PIN back into the password; homed,
//! `pam_unix` and the keyring see an ordinary sign-in. Because encrypting needs only the public half, a new password can
//! be stored without the PIN.
//!
//! A request is NUL-separated fields, ended by shutting down the write side:
//!
//! * `status\0USER`: `ok\0AVAILABLE\0ENROLLED`, each `yes` or `no`; `ENROLLED` is `stale` when the password was changed
//!   since the PIN was set up, which stays so until it is set up again or removed. Anyone may ask.
//! * `enroll\0USER\0PASSWORD\0PIN`: `ok`, `wrong-password`, `weak-pin`, `unavailable`, `password-too-long` or `error`.
//! * `update\0USER\0PASSWORD`, after a password change: `ok` when the PIN now gives the new password, `no-pin`,
//!   `wrong-password` or `error`.
//! * `remove\0USER`: `ok`.
//! * `unlock\0USER\0INPUT`: `password` (the input is the password), `pass` (not a PIN), `unlocked\0PASSWORD`, `wrong`,
//!   `blocked`, `stale`, `unusable` or `error`.
//!
//! All but `status` are for root and the account itself.

use std::{
    ffi::{CStr, CString},
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use zeroize::Zeroizing;

const STATE_DIR: &str = "/var/lib/oculus-pin";
/// Wrong PINs in a row before the PIN is turned off until the password is used.
const MAX_FAILURES: u32 = 5;
const PIN_LENGTH: std::ops::RangeInclusive<usize> = 4..=12;
/// Well within what one RSA-2048 OAEP block holds.
const MAX_SECRET: usize = 128;

type Secret = Zeroizing<Vec<u8>>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[link(name = "crypt")]
unsafe extern "C" {
    fn crypt(key: *const libc::c_char, setting: *const libc::c_char) -> *const libc::c_char;
}

struct Account {
    uid: u32,
    /// The crypt(3) hash of the password. `systemd-homed` users have it here too, through nss-systemd.
    hash: CString,
}

fn account(name: &str) -> Result<Account> {
    let c_name = CString::new(name)?;
    let mut buffer = vec![0 as libc::c_char; 65536];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let code = unsafe { libc::getpwnam_r(c_name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    if code != 0 || found.is_null() {
        return Err(format!("no account named {name}").into());
    }
    let uid = entry.pw_uid;
    if uid < 1000 || uid == 65534 {
        return Err("system accounts have no PIN".into());
    }

    let mut shadow: libc::spwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let code = unsafe { libc::getspnam_r(c_name.as_ptr(), &mut shadow, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    if code != 0 || found.is_null() {
        return Err(format!("no password entry for {name}").into());
    }
    let hash = unsafe { CStr::from_ptr(shadow.sp_pwdp) }.to_owned();
    Ok(Account { uid, hash })
}

fn password_matches(account: &Account, password: &[u8]) -> bool {
    let hash = account.hash.to_bytes();
    // Locked ("!...") and password-less accounts match nothing.
    if password.is_empty() || !hash.starts_with(b"$") {
        return false;
    }
    let Ok(password) = CString::new(password) else { return false };
    let result = unsafe { crypt(password.as_ptr(), account.hash.as_ptr()) };
    !result.is_null() && unsafe { CStr::from_ptr(result) }.to_bytes() == hash
}

fn looks_like_pin(input: &[u8]) -> bool {
    PIN_LENGTH.contains(&input.len()) && input.iter().all(u8::is_ascii_digit)
}

/// Refuses one repeated digit and straight runs, the first guesses anyone would make.
fn pin_is_acceptable(pin: &[u8]) -> bool {
    if !looks_like_pin(pin) {
        return false;
    }
    let steps = |step: u8| pin.windows(2).all(|w| (w[1] + 10 - w[0]) % 10 == step);
    !(steps(0) || steps(1) || steps(9))
}

/// One user's PIN, in `STATE_DIR/USER`: the TPM key, and the password encrypted to it.
struct Store(PathBuf);

impl Store {
    fn new(user: &str) -> Result<Self> {
        if user.is_empty() || user.starts_with('.') || user.contains('/') {
            return Err("invalid user name".into());
        }
        let base = std::env::var_os("STATE_DIRECTORY").map(PathBuf::from).unwrap_or_else(|| STATE_DIR.into());
        Ok(Self(base.join(user)))
    }

    fn public(&self) -> PathBuf {
        self.0.join("key.pub")
    }

    /// The private half, wrapped by the TPM: of no use elsewhere, or without the PIN.
    fn private(&self) -> PathBuf {
        self.0.join("key.priv")
    }

    /// The public half, for encrypting a password to the key.
    fn pem(&self) -> PathBuf {
        self.0.join("key.pem")
    }

    fn secret(&self) -> PathBuf {
        self.0.join("password")
    }

    fn failures_file(&self) -> PathBuf {
        self.0.join("failures")
    }

    fn has_key(&self) -> bool {
        self.public().exists() && self.private().exists() && self.pem().exists()
    }

    fn enrolled(&self) -> bool {
        self.has_key() && self.secret().exists()
    }

    /// Encrypts `password` to the key and notes which password that is.
    fn set_password(&self, account: &Account, password: &[u8]) -> Result<()> {
        write_private(&self.secret(), &encrypt(&self.pem(), password)?)?;
        write_private(&self.hash_file(), account.hash.to_bytes())?;
        self.set_failures(0)?;
        Ok(())
    }

    /// The password hash the PIN was set up for: tells a password change without the TPM.
    fn hash_file(&self) -> PathBuf {
        self.0.join("hash")
    }

    /// Whether the password was changed since the PIN was set up. The old password is deleted as soon as that is seen; the
    /// rest stays, so that the user can be asked to set the PIN up again, and System Settings can store the new one.
    fn stale(&self, account: &Account) -> io::Result<bool> {
        let stale = match fs::read(self.hash_file()) {
            Ok(hash) => hash != account.hash.to_bytes(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if stale {
            match fs::remove_file(self.secret()) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        Ok(stale)
    }

    fn failures(&self) -> u32 {
        match fs::read_to_string(self.failures_file()) {
            Ok(text) => text.trim().parse().unwrap_or(MAX_FAILURES),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(_) => MAX_FAILURES,
        }
    }

    fn set_failures(&self, count: u32) -> io::Result<()> {
        write_private(&self.failures_file(), count.to_string().as_bytes())
    }

    fn remove(&self) -> io::Result<()> {
        match fs::remove_dir_all(&self.0) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Holds off other instances while the failure count is read and written.
    fn lock(&self) -> io::Result<fs::File> {
        let base = self.0.parent().expect("a user directory has a parent");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
        let file = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(base.join(".lock"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("new");
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

enum Unsealed {
    Secret(Secret),
    WrongPin,
    LockedOut,
    /// Sealed by a TPM that has since been cleared, or by another one.
    Unusable,
}

/// The TPM, through tpm2-tools. Secrets go through pipes, apart from the PIN at enrolment, which passes through a file in
/// the private runtime directory. Sessions are salted and encrypt their parameters, so neither the PIN nor the password
/// crosses the TPM bus in the clear.
struct Tpm {
    work: PathBuf,
}

impl Tpm {
    fn available() -> bool {
        Command::new("/usr/bin/systemd-analyze")
            .args(["has-tpm2", "--quiet"])
            .status()
            .is_ok_and(|status| status.success())
    }

    fn new() -> Result<Self> {
        let base = std::env::var_os("RUNTIME_DIRECTORY").map(PathBuf::from).ok_or("no runtime directory")?;
        let work = base.join("tpm");
        let _ = fs::remove_dir_all(&work);
        fs::DirBuilder::new().mode(0o700).create(&work)?;
        let tpm = Self { work };
        // The same key every time, from the owner hierarchy's seed: nothing to store.
        // `noda`: otherwise a locked out TPM refuses to use this key at all, and nothing could tell why
        let attributes = "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda";
        let arguments = ["-C", "o", "-g", "sha256", "-G", "ecc256", "-a", attributes, "-c", "primary.ctx"];
        tpm.run("createprimary", &arguments, b"")?;
        Ok(tpm)
    }

    fn command(&self, tool: &str, arguments: &[&str]) -> Command {
        let mut command = Command::new(format!("/usr/bin/tpm2_{tool}"));
        command.args(arguments).current_dir(&self.work).env("TPM2TOOLS_TCTI", "device:/dev/tpmrm0");
        command
    }

    fn output(&self, tool: &str, arguments: &[&str], input: &[u8]) -> Result<std::process::Output> {
        let mut child = self
            .command(tool, arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().ok_or("no pipe")?.write_all(input)?;
        Ok(child.wait_with_output()?)
    }

    fn run(&self, tool: &str, arguments: &[&str], input: &[u8]) -> Result<()> {
        let output = self.output(tool, arguments, input)?;
        if !output.status.success() {
            return Err(format!("tpm2_{tool}: {}", String::from_utf8_lossy(&output.stderr).trim()).into());
        }
        Ok(())
    }

    fn session(&self) -> Result<()> {
        self.run("startauthsession", &["--hmac-session", "-c", "primary.ctx", "-S", "session.ctx"], b"")?;
        self.run("sessionconfig", &["session.ctx", "--enable-decrypt", "--enable-encrypt"], b"")
    }

    /// Makes a key that the PIN authorises, in `store`. Without `noda`, wrong PINs count towards the TPM's lockout.
    fn create_key(&self, pin: &[u8], store: &Store) -> Result<()> {
        self.session()?;
        write_private(&self.work.join("pin"), pin)?;
        let arguments = [
            "-C", "primary.ctx", "-G", "rsa2048", "-p", "file:pin",
            "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|decrypt",
            "-u", "key.pub", "-r", "key.priv", "-S", "session.ctx",
        ];
        let created = self.run("create", &arguments, b"");
        let _ = fs::remove_file(self.work.join("pin"));
        created?;
        self.run("load", &["-C", "primary.ctx", "-u", "key.pub", "-r", "key.priv", "-c", "key.ctx"], b"")?;
        self.run("readpublic", &["-c", "key.ctx", "-f", "pem", "-o", "key.pem"], b"")?;
        write_private(&store.public(), &fs::read(self.work.join("key.pub"))?)?;
        write_private(&store.private(), &fs::read(self.work.join("key.priv"))?)?;
        write_private(&store.pem(), &fs::read(self.work.join("key.pem"))?)?;
        Ok(())
    }

    fn decrypt(&self, pin: &[u8], store: &Store) -> Result<Unsealed> {
        self.try_decrypt(pin, store).or_else(|error| classify(&error.to_string()).ok_or(error))
    }

    fn try_decrypt(&self, pin: &[u8], store: &Store) -> Result<Unsealed> {
        fs::copy(store.public(), self.work.join("key.pub"))?;
        fs::copy(store.private(), self.work.join("key.priv"))?;
        fs::copy(store.secret(), self.work.join("password"))?;
        self.run("load", &["-C", "primary.ctx", "-u", "key.pub", "-r", "key.priv", "-c", "key.ctx"], b"")?;
        self.session()?;
        let arguments = ["-c", "key.ctx", "-p", "session:session.ctx+file:-", "-s", "oaep", "password"];
        let output = self.output("rsadecrypt", &arguments, pin)?;
        let stdout = Zeroizing::new(output.stdout);
        if output.status.success() {
            return Ok(Unsealed::Secret(stdout));
        }
        Err(format!("tpm2_rsadecrypt: {}", String::from_utf8_lossy(&output.stderr).trim()).into())
    }
}

/// Encrypts with the public half of a PIN's key. Needs neither the PIN nor the TPM.
fn encrypt(pem: &Path, password: &[u8]) -> Result<Vec<u8>> {
    let mut child = Command::new("/usr/bin/openssl")
        .args(["pkeyutl", "-encrypt", "-pubin", "-inkey"])
        .arg(pem)
        .args(["-pkeyopt", "rsa_padding_mode:oaep"])
        .args(["-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("no pipe")?.write_all(password)?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!("openssl: {}", String::from_utf8_lossy(&output.stderr).trim()).into());
    }
    Ok(output.stdout)
}

/// What a failed tpm2 tool says about the PIN, if anything. Codes are the TPM's, as the tools print them.
fn classify(error: &str) -> Option<Unsealed> {
    let error = error.to_ascii_lowercase();
    // TPM_RC_AUTH_FAIL (for session 1), TPM_RC_LOCKOUT, TPM_RC_INTEGRITY (for parameter 1)
    if error.contains("(0x98e)") {
        Some(Unsealed::WrongPin)
    } else if error.contains("(0x921)") || error.contains("(0x00000921)") {
        Some(Unsealed::LockedOut)
    } else if error.contains("(0x1df)") || error.contains("(0x000001df)") {
        Some(Unsealed::Unusable)
    } else {
        None
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

fn reply(status: &str) -> Secret {
    Zeroizing::new(status.as_bytes().to_vec())
}

fn enroll(user: &str, password: &[u8], pin: &[u8]) -> Result<Secret> {
    if !Tpm::available() {
        return Ok(reply("unavailable"));
    }
    let account = account(user)?;
    if !password_matches(&account, password) {
        return Ok(reply("wrong-password"));
    }
    if password.len() > MAX_SECRET {
        return Ok(reply("password-too-long"));
    }
    if !pin_is_acceptable(pin) || pin == password {
        return Ok(reply("weak-pin"));
    }
    let store = Store::new(user)?;
    let _lock = store.lock()?;
    store.remove()?;
    fs::DirBuilder::new().mode(0o700).create(&store.0)?;
    let done = Tpm::new()
        .and_then(|tpm| tpm.create_key(pin, &store))
        .and_then(|()| store.set_password(&account, password));
    if let Err(error) = done {
        store.remove()?;
        return Err(error);
    }
    Ok(reply("ok"))
}

fn update(account: &Account, store: &Store, password: &[u8]) -> Result<Secret> {
    if !store.has_key() {
        return Ok(reply("no-pin"));
    }
    if password.len() > MAX_SECRET || !password_matches(account, password) {
        return Ok(reply("wrong-password"));
    }
    store.set_password(account, password)?;
    Ok(reply("ok"))
}

/// The whole sign-in decision, with the TPM behind `unseal` so that it can be tested.
fn unlock(
    account: &Account,
    store: &Store,
    input: &[u8],
    unseal: impl FnOnce(&Store, &[u8]) -> Result<Unsealed>,
) -> Result<Secret> {
    let stale = store.stale(account)?;
    if password_matches(account, input) {
        if store.enrolled() {
            store.set_failures(0)?;
        }
        return Ok(reply("password"));
    }
    if stale && looks_like_pin(input) {
        return Ok(reply("stale"));
    }
    if !store.enrolled() || !looks_like_pin(input) {
        return Ok(reply("pass"));
    }
    let failures = store.failures();
    if failures >= MAX_FAILURES {
        return Ok(reply("blocked"));
    }
    // Counted before the attempt, so that killing this process does not give a free guess.
    store.set_failures(failures + 1)?;
    match unseal(store, input)? {
        Unsealed::Secret(password) if password_matches(account, &password) => {
            store.set_failures(0)?;
            let mut answer = reply("unlocked");
            answer.push(0);
            answer.extend_from_slice(&password);
            Ok(answer)
        }
        Unsealed::Secret(_) => {
            // Not the password this account has: nothing to keep.
            store.remove()?;
            Ok(reply("stale"))
        }
        Unsealed::WrongPin if failures + 1 < MAX_FAILURES => Ok(reply("wrong")),
        Unsealed::WrongPin => Ok(reply("blocked")),
        Unsealed::LockedOut => {
            store.set_failures(failures)?;
            Ok(reply("blocked"))
        }
        Unsealed::Unusable => {
            store.remove()?;
            Ok(reply("unusable"))
        }
    }
}

fn handle(request: &[u8], peer: u32) -> Result<Secret> {
    let mut fields = request.split(|&b| b == 0);
    let verb = fields.next().unwrap_or_default();
    let user = std::str::from_utf8(fields.next().ok_or("no user")?)?;
    let rest: Vec<&[u8]> = fields.collect();

    if verb == b"status" {
        let available = Tpm::available();
        let mut enrolled = "no";
        if available {
            let store = Store::new(user)?;
            let _lock = store.lock()?;
            if account(user).is_ok_and(|account| store.stale(&account).unwrap_or(false)) {
                enrolled = "stale";
            } else if store.enrolled() {
                enrolled = "yes";
            }
        }
        let available = if available { "yes" } else { "no" };
        return Ok(reply(&format!("ok\0{available}\0{enrolled}")));
    }

    let account = account(user)?;
    if peer != 0 && peer != account.uid {
        return Err(format!("uid {peer} may not act for {user}").into());
    }
    match (verb, rest.as_slice()) {
        (b"enroll", [password, pin]) => enroll(user, password, pin),
        (b"update", [password]) => {
            let store = Store::new(user)?;
            let _lock = store.lock()?;
            update(&account, &store, password)
        }
        (b"remove", []) => {
            let store = Store::new(user)?;
            let _lock = store.lock()?;
            store.remove()?;
            Ok(reply("ok"))
        }
        (b"unlock", [input]) => {
            let store = Store::new(user)?;
            let _lock = store.lock()?;
            unlock(&account, &store, input, |store, pin| Tpm::new()?.decrypt(pin, store))
        }
        _ => Err("unknown request".into()),
    }
}

fn peer_uid(fd: i32) -> io::Result<u32> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let code = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut credentials as *mut libc::ucred).cast(), &mut length)
    };
    if code != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials.uid)
}

fn serve() -> Result<()> {
    let peer = peer_uid(0)?;
    let mut request = Zeroizing::new(Vec::with_capacity(4096));
    io::stdin().take(4096).read_to_end(&mut request)?;
    let answer = handle(&request, peer).unwrap_or_else(|error| {
        eprintln!("oculus-pin: {error}");
        reply("error")
    });
    io::stdout().write_all(&answer)?;
    io::stdout().flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oculus-pin: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"correct horse";
    // crypt(3) of PASSWORD
    const HASH: &str = "$6$oculuspintest$";

    fn test_account() -> Account {
        let password = CString::new(PASSWORD).unwrap();
        let setting = CString::new(HASH).unwrap();
        let hash = unsafe { CStr::from_ptr(crypt(password.as_ptr(), setting.as_ptr())) }.to_owned();
        Account { uid: 1000, hash }
    }

    fn enrolled_store(directory: &Path) -> Store {
        let store = Store(directory.join("user"));
        fs::create_dir(&store.0).unwrap();
        for file in [store.public(), store.private(), store.pem(), store.secret()] {
            fs::write(file, b"").unwrap();
        }
        store
    }

    fn sealed(secret: &'static [u8]) -> impl FnOnce(&Store, &[u8]) -> Result<Unsealed> {
        move |_, pin| {
            Ok(if pin == b"274981" { Unsealed::Secret(Zeroizing::new(secret.to_vec())) } else { Unsealed::WrongPin })
        }
    }

    fn never(_: &Store, _: &[u8]) -> Result<Unsealed> {
        panic!("the TPM was asked")
    }

    #[test]
    fn pin_rules() {
        for good in [b"4827".as_slice(), b"274981", b"100000", b"123457"] {
            assert!(pin_is_acceptable(good), "{good:?}");
        }
        for bad in [b"482".as_slice(), b"0000", b"1234", b"4321", b"12345", b"000000", b"123456", b"987654", b"789012", b"27498a", b"2749812749812"] {
            assert!(!pin_is_acceptable(bad), "{bad:?}");
        }
    }

    #[test]
    fn locked_account_matches_nothing() {
        let account = Account { uid: 1000, hash: CString::new("!*").unwrap() };
        assert!(!password_matches(&account, b"!*"));
        assert!(!password_matches(&account, b""));
    }

    #[test]
    fn password_and_other_input_never_reach_the_tpm() {
        let directory = tempfile::tempdir().unwrap();
        let store = enrolled_store(directory.path());
        store.set_failures(MAX_FAILURES).unwrap();
        assert_eq!(&unlock(&test_account(), &store, b"typo", never).unwrap()[..], b"pass");
        assert_eq!(&unlock(&test_account(), &store, PASSWORD, never).unwrap()[..], b"password");
        assert_eq!(store.failures(), 0);
    }

    #[test]
    fn right_pin_gives_the_password() {
        let directory = tempfile::tempdir().unwrap();
        let store = enrolled_store(directory.path());
        let answer = unlock(&test_account(), &store, b"274981", sealed(PASSWORD)).unwrap();
        assert_eq!(&answer[..], b"unlocked\0correct horse");
        assert_eq!(store.failures(), 0);
    }

    #[test]
    fn wrong_pins_turn_the_pin_off() {
        let directory = tempfile::tempdir().unwrap();
        let store = enrolled_store(directory.path());
        for attempt in 1..=MAX_FAILURES {
            let expected: &[u8] = if attempt < MAX_FAILURES { b"wrong" } else { b"blocked" };
            assert_eq!(&unlock(&test_account(), &store, b"111111", sealed(PASSWORD)).unwrap()[..], expected);
        }
        assert_eq!(&unlock(&test_account(), &store, b"274981", never).unwrap()[..], b"blocked");
    }

    #[test]
    fn changed_password_drops_the_pin() {
        let directory = tempfile::tempdir().unwrap();
        let store = enrolled_store(directory.path());
        let answer = unlock(&test_account(), &store, b"274981", sealed(b"old password")).unwrap();
        assert_eq!(&answer[..], b"stale");
        assert!(!store.enrolled());
    }

    #[test]
    fn password_change_is_noticed() {
        let directory = tempfile::tempdir().unwrap();
        let store = enrolled_store(directory.path());
        fs::write(store.hash_file(), "$6$another$hash").unwrap();
        // A PIN is refused without asking the TPM, and it stays known as out of date
        for _ in 0..2 {
            assert_eq!(&unlock(&test_account(), &store, b"274981", never).unwrap()[..], b"stale");
        }
        assert!(!store.enrolled());
        assert_eq!(&unlock(&test_account(), &store, PASSWORD, never).unwrap()[..], b"password");
        assert!(store.stale(&test_account()).unwrap());
    }

    #[test]
    fn new_password_is_stored_without_the_pin() {
        let directory = tempfile::tempdir().unwrap();
        let store = enrolled_store(directory.path());
        // A real public key, so that openssl has something to encrypt to
        let openssl = |arguments: &[&str]| {
            assert!(Command::new("/usr/bin/openssl").args(arguments).current_dir(&store.0).status().unwrap().success());
        };
        openssl(&["genpkey", "-quiet", "-algorithm", "rsa", "-out", "test.key"]);
        openssl(&["pkey", "-in", "test.key", "-pubout", "-out", "key.pem"]);
        fs::write(store.hash_file(), "$6$another$hash").unwrap();

        assert_eq!(&update(&test_account(), &store, b"not it").unwrap()[..], b"wrong-password");
        assert!(store.stale(&test_account()).unwrap());
        assert_eq!(&update(&test_account(), &store, PASSWORD).unwrap()[..], b"ok");
        assert!(store.enrolled() && !store.stale(&test_account()).unwrap());
    }

    #[test]
    fn tpm_errors() {
        assert!(matches!(classify("ERROR: Esys_Unseal(0x98E) - ..."), Some(Unsealed::WrongPin)));
        assert!(matches!(classify("ERROR: Esys_Load(0x921) - ..."), Some(Unsealed::LockedOut)));
        assert!(matches!(classify("ERROR: Esys_Load(0x1DF) - ..."), Some(Unsealed::Unusable)));
        assert!(classify("Could not open /dev/tpmrm0").is_none());
    }

    #[test]
    fn user_names_stay_inside_the_state_directory() {
        for name in ["", "..", ".lock", "a/b"] {
            assert!(Store::new(name).is_err(), "{name}");
        }
    }
}
