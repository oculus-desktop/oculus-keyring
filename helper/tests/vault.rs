use oculus_keyring::vault::{session_opened, signing_in};

const UID: u32 = 1234;

fn dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("vault");
    (root, dir)
}

#[test]
fn a_password_counts_once_its_session_opens() {
    let (_root, dir) = dir();
    signing_in(&dir, UID, true).unwrap();
    assert!(!dir.join("1234").exists());
    session_opened(&dir, UID, "7").unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("1234")).unwrap(), "7");
}

#[test]
fn a_sign_in_without_a_password_does_not_count() {
    let (_root, dir) = dir();
    // A wrong password, which opens no session, then a fingerprint
    signing_in(&dir, UID, true).unwrap();
    signing_in(&dir, UID, false).unwrap();
    session_opened(&dir, UID, "7").unwrap();
    assert!(!dir.join("1234").exists());
}

#[test]
fn a_sign_in_without_a_session_does_not_count() {
    let (_root, dir) = dir();
    signing_in(&dir, UID, true).unwrap();
    session_opened(&dir, UID, "").unwrap();
    assert!(!dir.join("1234").exists());
}
