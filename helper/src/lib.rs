//! Operations on the files behind the user's `login` keyring. Everything here runs with the user's own uid and works on
//! explicit paths, so it can be tested on temporary directories.

pub mod passkey;
pub mod tpm;
pub mod vault;

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use oo7::{
    Secret,
    file::{Error as FileError, UnlockedKeyring},
};

/// Name of the systemd credential oo7-daemon.service imports.
pub const CREDENTIAL: &str = "oo7.keyring-encryption-password";

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct Paths {
    /// `~/.local/share`
    pub data_dir: PathBuf,
    /// The sealed credential in the user's encrypted credstore.
    pub credential: PathBuf,
}

impl Paths {
    pub fn for_home(home: &Path) -> Self {
        Self {
            data_dir: home.join(".local/share"),
            credential: home.join(".config/credstore.encrypted").join(CREDENTIAL),
        }
    }

    pub fn keyring(&self) -> PathBuf {
        self.data_dir.join("keyrings/v1/login.keyring")
    }

    /// The gnome-keyring era file, which oo7 converts and then leaves in place.
    pub fn legacy(&self) -> PathBuf {
        self.data_dir.join("keyrings/login.keyring")
    }

    fn legacy_stamp(&self) -> PathBuf {
        self.data_dir.join("keyrings/login.keyring.migrated")
    }

    /// Password-encrypted copy kept until the new key has been seen to work.
    pub fn backup(&self) -> PathBuf {
        self.data_dir.join("keyrings/v1/login.keyring.pre-tpm")
    }

    fn has_legacy(&self) -> bool {
        self.legacy().exists() && !self.legacy_stamp().exists()
    }
}

/// What a secret does with the login keyring.
pub enum Open {
    Opened(Box<UnlockedKeyring>),
    WrongSecret,
    Missing,
}

/// Tries `secret` on the login keyring without changing anything on disk.
pub async fn open(paths: &Paths, secret: &[u8]) -> Result<Open> {
    let secret = Secret::blob(secret);
    let result = if paths.keyring().exists() {
        UnlockedKeyring::load(paths.keyring(), Some(secret)).await
    } else if paths.has_legacy() {
        // Converted in memory only; written by whoever calls write().
        UnlockedKeyring::open_at(&paths.data_dir, "login", Some(secret)).await
    } else {
        return Ok(Open::Missing);
    };
    match result {
        Ok(keyring) => Ok(Open::Opened(Box::new(keyring))),
        Err(FileError::IncorrectSecret | FileError::MacError) => Ok(Open::WrongSecret),
        Err(error) => Err(error.into()),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rekey {
    Done,
    WrongSecret,
    Missing,
}

/// Re-encrypts the login keyring from `old` to `new`. With `backup`, a copy of the file as it was is kept.
pub async fn rekey(paths: &Paths, old: &[u8], new: &[u8], backup: bool) -> Result<Rekey> {
    let keyring = match open(paths, old).await? {
        Open::Opened(keyring) => keyring,
        Open::WrongSecret => return Ok(Rekey::WrongSecret),
        Open::Missing => return Ok(Rekey::Missing),
    };
    let from_legacy = !paths.keyring().exists();
    if from_legacy {
        make_private_dir(paths.keyring().parent().unwrap())?;
        keyring.write().await?;
        write_private(&paths.legacy_stamp(), b"")?;
    }
    if backup {
        write_private(&paths.backup(), &fs::read(paths.keyring())?)?;
    }
    keyring.change_secret(Secret::blob(new)).await?;
    Ok(Rekey::Done)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Provision {
    /// The TPM key opens the keyring, or there is no keyring yet.
    Ready,
    /// Neither the key nor the login password opens it.
    WrongPassword,
}

/// Moves the login keyring to the TPM key. Safe to repeat: a run interrupted after the credential was written is
/// finished by the next one.
pub async fn provision(paths: &Paths, password: &[u8], key: &[u8], sealed: Option<&[u8]>) -> Result<Provision> {
    // The credential goes first, so the key of a re-encrypted keyring is never only in memory.
    if let Some(sealed) = sealed {
        make_private_dir(paths.credential.parent().unwrap())?;
        write_private(&paths.credential, sealed)?;
    }
    match open(paths, key).await? {
        Open::Missing => Ok(Provision::Ready),
        Open::Opened(_) if paths.keyring().exists() => {
            remove_password_copies(paths)?;
            Ok(Provision::Ready)
        }
        _ => Ok(match rekey(paths, password, key, true).await? {
            Rekey::Done | Rekey::Missing => Provision::Ready,
            Rekey::WrongSecret => Provision::WrongPassword,
        }),
    }
}

/// Once the TPM key has opened the keyring, nothing encrypted with a password should stay behind.
fn remove_password_copies(paths: &Paths) -> io::Result<()> {
    let mut stale = vec![paths.backup()];
    if paths.legacy_stamp().exists() {
        stale.extend([paths.legacy(), paths.legacy_stamp()]);
    }
    for path in stale {
        match fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Renames the keyring (and, with `credential`, the sealed key) out of the way. Nothing is deleted.
pub fn set_aside(paths: &Paths, credential: bool) -> io::Result<()> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut files = vec![paths.keyring(), paths.legacy()];
    if credential {
        files.push(paths.credential.clone());
    }
    for path in files {
        if path.exists() {
            let mut name = path.clone().into_os_string();
            name.push(format!(".old-{stamp}"));
            fs::rename(&path, name)?;
        }
    }
    match fs::remove_file(paths.legacy_stamp()) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub fn make_private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Writes a 0600 file by renaming a complete temporary file over it.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut temporary = path.to_path_buf().into_os_string();
    temporary.push(".new");
    let temporary = PathBuf::from(temporary);
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}
