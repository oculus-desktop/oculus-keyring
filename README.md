# oculus-keyring

The login keyring (oo7) on Oculus Desktop: how it is opened, and the interfaces for it.

| Piece | What it does |
|---|---|
| `/usr/libexec/oculus-keyring` (`helper/`, Rust) | PAM hooks. With a TPM, the `login` keyring is encrypted with a random key sealed to it (a systemd credential `oo7-daemon` imports). Existing keyrings are moved over at the next login. |
| `oculus-keyring-unlock` | Asks for the previous password at login when the login password no longer opens the keyring. |
| `oculus-keyring-prompter` | The `org.gnome.keyring.SystemPrompter` that shows unlock and password prompts. |
| `com.oculusdesktop.keyring` | Keyring manager: browse, search, copy and delete saved passwords; lock and change the password of other keyrings. |

## What the TPM protects, and what it does not

The keyring file cannot be password-guessed on another machine. The user's own programs, and root on this machine, can
unseal the key. Clearing the TPM, reinstalling, or moving the home folder to another computer loses access to the saved
passwords (the files are kept). Keyrings other than `login` stay password-based.

## Wiring (done by the image)

`greetd` PAM: `oculus-keyring-pam-auth` after `system-auth`, and `oculus-keyring skip-pam-oo7` before the `pam_oo7`
session line. The auth hook needs the SELinux label `xdm_unconfined_exec_t`.

## Building

    meson setup build --prefix=/usr && ninja -C build
    cd helper && cargo test

`helper/` must use the same `oo7` version as the oo7 programs in the image.
