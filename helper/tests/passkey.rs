//! `oculus-passkey` as systemd starts it: the connection as its input and output.

use std::{
    io::{Read, Write},
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command, Stdio},
};

#[test]
fn answers_on_the_connection() {
    let runtime = tempfile::tempdir().unwrap();
    let (mut client, server) = UnixStream::pair().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_oculus-passkey"))
        .env("RUNTIME_DIRECTORY", runtime.path())
        .stdin(Stdio::from(OwnedFd::from(server.try_clone().unwrap())))
        .stdout(Stdio::from(OwnedFd::from(server)))
        .spawn()
        .unwrap();
    client.write_all(b"nonsense").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    assert_eq!(answer, "error");
    assert!(child.wait().unwrap().success());
}
