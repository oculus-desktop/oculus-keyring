use std::{collections::HashMap, fs};

use oculus_keyring::*;
use oo7::{Secret, file::UnlockedKeyring};

const PASSWORD: &[u8] = b"login password";
const KEY: &[u8] = b"0123456789abcdef";

fn paths() -> (tempfile::TempDir, Paths) {
    let home = tempfile::tempdir().unwrap();
    let paths = Paths::for_home(home.path());
    (home, paths)
}

async fn keyring_with_item(paths: &Paths, secret: &[u8]) {
    make_private_dir(paths.keyring().parent().unwrap()).unwrap();
    let keyring = UnlockedKeyring::open_at(&paths.data_dir, "login", Some(Secret::blob(secret))).await.unwrap();
    let attributes = HashMap::from([("app", "test")]);
    keyring.create_item("Token", &attributes, Secret::text("s3cret"), true).await.unwrap();
}

async fn item_count(paths: &Paths, secret: &[u8]) -> Option<usize> {
    match open(paths, secret).await.unwrap() {
        Open::Opened(keyring) => Some(keyring.n_items().await),
        _ => None,
    }
}

#[tokio::test]
async fn without_a_keyring_only_the_credential_is_written() {
    let (_home, paths) = paths();
    let result = provision(&paths, PASSWORD, KEY, Some(b"sealed")).await.unwrap();
    assert_eq!(result, Provision::Ready);
    assert_eq!(fs::read(&paths.credential).unwrap(), b"sealed");
    assert!(!paths.keyring().exists());
}

#[tokio::test]
async fn migration_keeps_items_and_drops_the_password() {
    let (_home, paths) = paths();
    keyring_with_item(&paths, PASSWORD).await;

    assert_eq!(provision(&paths, PASSWORD, KEY, Some(b"sealed")).await.unwrap(), Provision::Ready);
    assert_eq!(item_count(&paths, KEY).await, Some(1));
    assert_eq!(item_count(&paths, PASSWORD).await, None);
    assert!(paths.backup().exists());

    // The next login sees the key work and removes the password-encrypted copy.
    assert_eq!(provision(&paths, PASSWORD, KEY, None).await.unwrap(), Provision::Ready);
    assert!(!paths.backup().exists());
}

#[tokio::test]
async fn an_interrupted_migration_is_finished() {
    let (_home, paths) = paths();
    keyring_with_item(&paths, PASSWORD).await;
    make_private_dir(paths.credential.parent().unwrap()).unwrap();
    write_private(&paths.credential, b"sealed").unwrap();

    assert_eq!(provision(&paths, PASSWORD, KEY, None).await.unwrap(), Provision::Ready);
    assert_eq!(item_count(&paths, KEY).await, Some(1));
}

#[tokio::test]
async fn a_wrong_password_changes_nothing_and_the_old_one_still_works() {
    let (_home, paths) = paths();
    keyring_with_item(&paths, b"older password").await;
    let before = fs::read(paths.keyring()).unwrap();

    assert_eq!(provision(&paths, PASSWORD, KEY, Some(b"sealed")).await.unwrap(), Provision::WrongPassword);
    assert_eq!(fs::read(paths.keyring()).unwrap(), before);

    assert_eq!(rekey(&paths, b"not it", KEY, true).await.unwrap(), Rekey::WrongSecret);
    assert_eq!(rekey(&paths, b"older password", KEY, true).await.unwrap(), Rekey::Done);
    assert_eq!(item_count(&paths, KEY).await, Some(1));
}

#[tokio::test]
async fn setting_aside_deletes_nothing() {
    let (_home, paths) = paths();
    keyring_with_item(&paths, PASSWORD).await;
    set_aside(&paths, false).unwrap();

    assert!(!paths.keyring().exists());
    let kept: Vec<_> = fs::read_dir(paths.keyring().parent().unwrap()).unwrap().collect();
    assert_eq!(kept.len(), 1);
}
