//! See `oculus_keyring::passkey`.

use std::{
    io::{self, Write},
    process::ExitCode,
};

use oculus_keyring::{
    passkey::{self, Peer, Service},
    tpm::{Result, Tpm},
};

fn peer(fd: i32) -> io::Result<Peer> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let code = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut credentials as *mut libc::ucred).cast(), &mut length)
    };
    if code != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Peer { uid: credentials.uid, pid: credentials.pid })
}

fn serve() -> Result<()> {
    let peer = peer(0)?;
    let service = Service {
        state: std::env::var_os("STATE_DIRECTORY").map(Into::into).unwrap_or_else(|| passkey::STATE_DIR.into()),
        runtime: Tpm::runtime_directory()?,
        check: vec!["/usr/bin/pkcheck".into()],
        connection: 0,
        has_tpm: Tpm::available,
    };
    let answer = service.handle(&passkey::read_request(io::stdin())?, &peer);
    io::stdout().write_all(answer.as_bytes())?;
    io::stdout().flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oculus-passkey: {error}");
            ExitCode::FAILURE
        }
    }
}
