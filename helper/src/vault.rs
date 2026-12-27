//! Who has signed in with a password and not out again. oculus-app-services opens an app's vault without a prompt
//! for them: its mark is `<dir>/<uid>`, in a folder only root reads or writes.
//!
//! The sign-in hook runs whether or not the password was right, so it only notes `<uid>.pending`. The session hook,
//! which runs after the sign-in succeeded, turns that into the mark.

use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub const DIR: &str = "/run/oculus-vault";

fn pending(dir: &Path, uid: u32) -> PathBuf {
    dir.join(format!("{uid}.pending"))
}

fn mark(dir: &Path, uid: u32) -> PathBuf {
    dir.join(uid.to_string())
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub fn signing_in(dir: &Path, uid: u32, with_password: bool) -> io::Result<()> {
    if !with_password {
        return ignore_missing(fs::remove_file(pending(dir, uid)));
    }
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(pending(dir, uid))?;
    Ok(())
}

pub fn session_opened(dir: &Path, uid: u32) -> io::Result<()> {
    ignore_missing(fs::rename(pending(dir, uid), mark(dir, uid)))
}

pub fn session_closed(dir: &Path, uid: u32) -> io::Result<()> {
    ignore_missing(fs::remove_file(mark(dir, uid)))?;
    ignore_missing(fs::remove_file(pending(dir, uid)))
}
