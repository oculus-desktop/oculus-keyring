//! The TPM, through tpm2-tools: what PIN sign-in (`oculus-pin`) and passkeys (`oculus-passkey`) share.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A working folder of one request's own, holding the primary key that all keys here are under. Sessions are salted with
/// it and encrypt their parameters, so secrets do not cross the TPM bus in the clear.
pub struct Tpm {
    pub work: PathBuf,
}

impl Tpm {
    pub fn available() -> bool {
        Command::new("/usr/bin/systemd-analyze")
            .args(["has-tpm2", "--quiet"])
            .status()
            .is_ok_and(|status| status.success())
    }

    /// Works in `base`, the service's private runtime directory.
    pub fn new(base: &Path) -> Result<Self> {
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

    /// The directory systemd gave the service.
    pub fn runtime_directory() -> Result<PathBuf> {
        Ok(std::env::var_os("RUNTIME_DIRECTORY").map(PathBuf::from).ok_or("no runtime directory")?)
    }

    fn command(&self, tool: &str, arguments: &[&str]) -> Command {
        let mut command = Command::new(format!("/usr/bin/tpm2_{tool}"));
        command.args(arguments).current_dir(&self.work);
        // Only tests set it, to use a software TPM: the services start with a clean environment
        if std::env::var_os("TPM2TOOLS_TCTI").is_none() {
            command.env("TPM2TOOLS_TCTI", "device:/dev/tpmrm0");
        }
        command
    }

    pub fn output(&self, tool: &str, arguments: &[&str], input: &[u8]) -> Result<Output> {
        let mut child = self
            .command(tool, arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().ok_or("no pipe")?.write_all(input)?;
        let output = child.wait_with_output()?;
        // A software TPM on its own, unlike /dev/tpmrm0, keeps what each tool loaded
        if std::env::var_os("TPM2TOOLS_TCTI").is_some() && tool != "flushcontext" {
            self.command("flushcontext", &["-t"]).output()?;
        }
        Ok(output)
    }

    pub fn run(&self, tool: &str, arguments: &[&str], input: &[u8]) -> Result<()> {
        let output = self.output(tool, arguments, input)?;
        if !output.status.success() {
            return Err(format!("tpm2_{tool}: {}", String::from_utf8_lossy(&output.stderr).trim()).into());
        }
        Ok(())
    }

    /// Starts `session.ctx`, an encrypted session.
    pub fn session(&self) -> Result<()> {
        self.run("startauthsession", &["--hmac-session", "-c", "primary.ctx", "-S", "session.ctx"], b"")?;
        self.run("sessionconfig", &["session.ctx", "--enable-decrypt", "--enable-encrypt"], b"")
    }

    /// Loads the key with these halves as `key.ctx`.
    pub fn load(&self, public: &[u8], private: &[u8]) -> Result<()> {
        write_private(&self.work.join("key.pub"), public)?;
        write_private(&self.work.join("key.priv"), private)?;
        self.run("load", &["-C", "primary.ctx", "-u", "key.pub", "-r", "key.priv", "-c", "key.ctx"], b"")
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

/// Writes a 0600 file by renaming a complete temporary file over it.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("new");
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}
