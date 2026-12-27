//! The program as PAM's session hook runs it. Nothing here has a sign-in noted, so nothing is written.

use std::process::Command;

fn run(args: &[&str], kind: &str, user: &str) -> bool {
    Command::new(env!("CARGO_BIN_EXE_oculus-keyring"))
        .args(args)
        .env("PAM_TYPE", kind)
        .env("PAM_USER", user)
        .env("XDG_SESSION_ID", "7")
        .status()
        .unwrap()
        .success()
}

#[test]
fn opening_a_session_without_a_noted_sign_in_succeeds() {
    assert!(run(&["session"], "open_session", "root"));
}

#[test]
fn closing_a_session_has_nothing_to_do() {
    // Not even the account is looked up
    assert!(run(&["session"], "close_session", "no such account"));
}

#[test]
fn an_unknown_account_or_command_fails() {
    assert!(!run(&["session"], "open_session", "no such account"));
    assert!(!run(&[], "open_session", "root"));
}
