use oculus_keyring::vault::{session_closed, session_opened, signing_in};

const UID: u32 = 1234;

fn dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("vault");
    (root, dir)
}

#[test]
fn a_password_counts_from_the_session_opening_to_its_closing() {
    let (_root, dir) = dir();
    signing_in(&dir, UID, true).unwrap();
    assert!(!dir.join("1234").exists());
    session_opened(&dir, UID).unwrap();
    assert!(dir.join("1234").exists());
    session_closed(&dir, UID).unwrap();
    assert!(!dir.join("1234").exists());
}

#[test]
fn a_sign_in_without_a_password_does_not_count() {
    let (_root, dir) = dir();
    // A wrong password, which opens no session, then a fingerprint
    signing_in(&dir, UID, true).unwrap();
    signing_in(&dir, UID, false).unwrap();
    session_opened(&dir, UID).unwrap();
    assert!(!dir.join("1234").exists());
}

#[test]
fn hooks_with_nothing_to_do_succeed() {
    let (_root, dir) = dir();
    signing_in(&dir, UID, false).unwrap();
    session_opened(&dir, UID).unwrap();
    session_closed(&dir, UID).unwrap();
}
