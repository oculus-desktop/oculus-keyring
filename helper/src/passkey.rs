//! `/usr/libexec/oculus-passkey`: the TPM keys behind the passkeys held on this computer. One connection to
//! `oculus-passkey.socket` starts one instance, with the connection as stdin and stdout.
//!
//! A key's authorisation is derived from a secret only root can read, the user and the site, so its halves (which the
//! user's keyring holds) are of no use without this service, and this service only uses them after PolicyKit has had the
//! person confirm with their password or PIN, in a prompt naming the site.
//!
//! A request is NUL-separated fields, ended by shutting down the write side; binary values are in hexadecimal. The user
//! is whoever is at the other end. Closing the connection cancels, and closes the prompt.
//!
//! * `status`: `ok\0yes` or `ok\0no`, whether there is a TPM.
//! * `create\0SITE`: `ok\0PUBLIC\0PRIVATE\0DER`, the new key's halves and its public key.
//! * `sign\0SITE\0PUBLIC\0PRIVATE\0DIGEST`: `ok\0SIGNATURE`, an ECDSA signature in DER.
//! * Otherwise `denied`, `unavailable`, `unusable` (the TPM was cleared, or the key is another computer's or site's) or
//!   `error`.

use std::{
    ffi::OsString,
    fs,
    io::{self, Read},
    os::{
        fd::RawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::tpm::{Result, Tpm, write_private};

pub const STATE_DIR: &str = "/var/lib/oculus-passkeys";
const CREATE_ACTION: &str = "com.oculusdesktop.passkey.create";
const USE_ACTION: &str = "com.oculusdesktop.passkey.use";

/// Who is at the other end of the connection.
pub struct Peer {
    pub uid: u32,
    pub pid: i32,
}

pub struct Service {
    /// Where the secret is kept.
    pub state: PathBuf,
    /// Where the TPM tools work.
    pub runtime: PathBuf,
    /// The `pkcheck` command line, and what a test puts in its place.
    pub check: Vec<OsString>,
    /// The connection, watched for the other end closing it.
    pub connection: RawFd,
    pub has_tpm: fn() -> bool,
}

impl Service {
    pub fn handle(&self, request: &[u8], peer: &Peer) -> String {
        self.try_handle(request, peer).unwrap_or_else(|error| {
            eprintln!("oculus-passkey: {error}");
            // TPM_RC_INTEGRITY for parameter 1: the key is not one this TPM can load
            let text = error.to_string().to_ascii_lowercase();
            if text.contains("(0x1df)") || text.contains("(0x000001df)") { "unusable" } else { "error" }.into()
        })
    }

    fn try_handle(&self, request: &[u8], peer: &Peer) -> Result<String> {
        let fields: Vec<&str> = std::str::from_utf8(request)?.split('\0').collect();
        if fields == ["status"] {
            return Ok(format!("ok\0{}", if (self.has_tpm)() { "yes" } else { "no" }));
        }
        if peer.uid < 1000 || peer.uid == 65534 {
            return Err("system accounts have no passkeys".into());
        }
        let (verb, site, rest) = match fields.as_slice() {
            [verb @ ("create" | "sign"), site, rest @ ..] => (*verb, *site, rest),
            _ => return Err("unknown request".into()),
        };
        // It is shown to the person, so nothing but a host name gets through
        if !site_is_valid(site) {
            return Err("invalid site".into());
        }
        if !(self.has_tpm)() {
            return Ok("unavailable".into());
        }
        match (verb, rest) {
            ("create", []) => {
                if !self.authorized(CREATE_ACTION, site, peer)? {
                    return Ok("denied".into());
                }
                self.create(site, peer)
            }
            ("sign", [public, private, digest]) => {
                let (public, private, digest) = (decode(public)?, decode(private)?, decode(digest)?);
                if digest.len() != 32 {
                    return Err("not a SHA-256 digest".into());
                }
                if !self.authorized(USE_ACTION, site, peer)? {
                    return Ok("denied".into());
                }
                self.sign(site, peer, &public, &private, &digest)
            }
            _ => Err("unknown request".into()),
        }
    }

    /// Has PolicyKit confirm it is the person, every time.
    fn authorized(&self, action: &str, site: &str, peer: &Peer) -> Result<bool> {
        let subject = format!("{},{},{}", peer.pid, start_time(peer.pid)?, peer.uid);
        let mut child = Command::new(&self.check[0])
            .args(&self.check[1..])
            .args(["--action-id", action, "--process", &subject, "--allow-user-interaction"])
            .args(["--detail", "site", site])
            // Ours are the connection: what pkcheck prints would become part of the reply
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status.success());
            }
            if hung_up(self.connection) {
                // Takes the prompt down with it
                child.kill()?;
                child.wait()?;
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The secret every key's authorisation comes from, made on first use.
    fn secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        let path = self.state.join("secret");
        if !path.exists() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.state)?;
            let mut bytes = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *bytes).map_err(|error| error.to_string())?;
            // Linked into place, so that of two first requests one secret wins
            let temporary = self.state.join(format!("secret.{}", std::process::id()));
            let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
            io::Write::write_all(&mut file, &*bytes)?;
            file.sync_all()?;
            let linked = fs::hard_link(&temporary, &path);
            fs::remove_file(&temporary)?;
            match linked {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error.into()),
                _ => {}
            }
        }
        let secret = Zeroizing::new(fs::read(path)?);
        if secret.len() != 32 {
            return Err("the secret is damaged".into());
        }
        Ok(secret)
    }

    fn authorisation(&self, site: &str, peer: &Peer) -> Result<Zeroizing<Vec<u8>>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret()?)?;
        mac.update(format!("{}\0{site}", peer.uid).as_bytes());
        Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
    }

    fn create(&self, site: &str, peer: &Peer) -> Result<String> {
        let authorisation = self.authorisation(site, peer)?;
        let tpm = Tpm::new(&self.runtime)?;
        tpm.session()?;
        write_private(&tpm.work.join("auth"), &authorisation)?;
        // `noda`: the authorisation is not guessable, so failures need not count towards the TPM's lockout
        let arguments = [
            "-C", "primary.ctx", "-G", "ecc256:ecdsa-sha256", "-p", "file:auth",
            "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign|noda",
            "-u", "key.pub", "-r", "key.priv", "-S", "session.ctx",
        ];
        tpm.run("create", &arguments, b"")?;
        let (public, private) = (fs::read(tpm.work.join("key.pub"))?, fs::read(tpm.work.join("key.priv"))?);
        tpm.load(&public, &private)?;
        tpm.run("readpublic", &["-c", "key.ctx", "-f", "der", "-o", "key.der"], b"")?;
        let der = fs::read(tpm.work.join("key.der"))?;
        Ok(format!("ok\0{}\0{}\0{}", encode(&public), encode(&private), encode(&der)))
    }

    fn sign(&self, site: &str, peer: &Peer, public: &[u8], private: &[u8], digest: &[u8]) -> Result<String> {
        let authorisation = self.authorisation(site, peer)?;
        let tpm = Tpm::new(&self.runtime)?;
        tpm.load(public, private)?;
        tpm.session()?;
        write_private(&tpm.work.join("digest"), digest)?;
        let arguments = [
            "-c", "key.ctx", "-p", "session:session.ctx+file:-", "-g", "sha256", "-s", "ecdsa",
            "-f", "plain", "-o", "signature", "-d", "digest",
        ];
        let output = tpm.output("sign", &arguments, &authorisation)?;
        if !output.status.success() {
            // TPM_RC_BAD_AUTH, or AUTH_FAIL: this key was made for another site or user, or with another secret
            let error = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if error.contains("(0x9a2)") || error.contains("(0x98e)") {
                return Ok("unusable".into());
            }
            return Err(format!("tpm2_sign: {}", error.trim()).into());
        }
        Ok(format!("ok\0{}", encode(&fs::read(tpm.work.join("signature"))?)))
    }
}

/// Reads one request.
pub fn read_request(input: impl Read) -> io::Result<Vec<u8>> {
    let mut request = Vec::new();
    input.take(8192).read_to_end(&mut request)?;
    Ok(request)
}

/// Whether the other end has closed the connection (rather than only finished writing).
fn hung_up(connection: RawFd) -> bool {
    let mut poll = libc::pollfd { fd: connection, events: 0, revents: 0 };
    let ready = unsafe { libc::poll(&mut poll, 1, 0) };
    ready > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR) != 0
}

/// When the process started, which together with its id tells PolicyKit which one is meant.
fn start_time(pid: i32) -> Result<u64> {
    let stat = fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat"))?;
    // The name, in parentheses, may hold anything: count from after it
    let after = stat.rsplit_once(") ").ok_or("unreadable process")?.1;
    Ok(after.split(' ').nth(19).ok_or("unreadable process")?.parse()?)
}

fn site_is_valid(site: &str) -> bool {
    !site.is_empty()
        && site.len() <= 253
        && !site.starts_with(['.', '-'])
        && site.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not hexadecimal".into());
    }
    Ok((0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16)).collect::<std::result::Result<_, _>>()?)
}

#[cfg(test)]
mod tests;
