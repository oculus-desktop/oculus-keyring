# oculus-keyring

The login keyring (oo7) on Oculus Desktop: how it is opened, and the interfaces for it.

| Piece | What it does |
|---|---|
| `/usr/libexec/oculus-keyring` (`helper/`, Rust) | PAM hooks. With a TPM, the `login` keyring is encrypted with a random key sealed to it (a systemd credential `oo7-daemon` imports). Existing keyrings are moved over at the next login. |
| `oculus-keyring-unlock` | Asks for the previous password at login when the login password no longer opens the keyring. |
| `/usr/libexec/oculus-pin` (`helper/`), `pam_oculus_pin.so` (`pam/`) | PIN sign-in, see below. |
| `com.oculusdesktop.keyring` | Keyring manager: browse, search, copy and delete saved passwords; lock and change the password of other keyrings. |

Unlock and password prompts come from `oculus-pantheon-agent-polkit` (`org.gnome.keyring.SystemPrompter`).

## What the TPM protects, and what it does not

The keyring file cannot be password-guessed on another machine. The user's own programs, and root on this machine, can
unseal the key. Clearing the TPM, reinstalling, or moving the home folder to another computer loses access to the saved
passwords (the files are kept). Keyrings other than `login` stay password-based.

## Apps' vaults

Signing in with a password or PIN also opens the vaults oculus-app-services keeps for apps (`KeepSecrets=yes`), until
sign-out. The sign-in hook notes that a password was typed, and the session hook, which runs only after a successful
sign-in, leaves `/run/oculus-vault/<uid>` naming the logind session. It counts only while that session lives. Fingerprint and automatic sign-ins leave nothing, so the app asks.

## PIN sign-in

With a TPM, a PIN of 4 to 12 digits can stand in for the password. The PIN authorises a decryption key inside the TPM,
and the password is encrypted to that key. `pam_oculus_pin.so` turns the PIN back into the password, so `systemd-homed`, `pam_unix` and the keyring see an ordinary sign-in, and the password keeps
working. `systemd-homed` has no PIN of its own, and its token and recovery key methods would either be accepted by every
PAM service or stop password changes.

`oculus-pin.socket` starts one `oculus-pin` per request; only root and the account itself can enrol, remove or try a PIN.
Five wrong PINs turn it off until the password is used. The TPM's own lockout covers someone who takes the disk; the
key is not bound to boot measurements. Clearing the TPM ends the PIN. A password changed in System Settings is stored for
the PIN automatically; after any other change the user is asked to set the PIN up again.

**Only the local screens may use the module** (`greetd`, `pantheon-screenlock`, and `polkit-1` with `local-only`). Never add it to a service that a remote
sign-in uses, and a lock screen that takes remote input (RDP) must use a PAM service without it.

## Wiring (done by the image)

`greetd` PAM: `oculus-keyring-pam-auth` after `system-auth`, and `oculus-keyring skip-pam-oo7` before the `pam_oo7`
session line. The auth hook needs the SELinux label `xdm_unconfined_exec_t`.
`greetd` and `pantheon-screenlock` PAM: `auth [success=ignore ignore=ignore default=die] pam_oculus_pin.so` before
`system-auth`. `polkit-1` PAM: the same line with `local-only` (SSH callers and RDP sessions are refused; gala marks an
RDP client with `$XDG_RUNTIME_DIR/oculus-remote-client`). The Pantheon polkit agent is a user service with no logind
session, so `local-only` accepts it, and only it, when its user's graphical session is local. `polkit-agent-helper.socket`
must stay disabled: a helper it starts is refused. `oculus-pin.socket` enabled by preset, and a SELinux rule for `greetd` to reach it.

## Building

    meson setup build --prefix=/usr && ninja -C build
    meson test -C build
    cd helper && cargo test

`helper/` must use the same `oo7` version as the oo7 programs in the image.

## Passkeys

`oculus-passkeys` (`src/passkeys/`) is what xdg-desktop-portal calls for its Credential portal, so it answers to the name
the portal has built in, `xyz.iinuwa.credentialsd.Credentials`. It takes calls from the portal only, and only for
browsers (Oculus Web). Passkeys held on this computer are items in the login keyring; their keys are in the TPM, and
`/usr/libexec/oculus-passkey` (`helper/src/passkey.rs`, root) signs with them only after the person has confirmed with
their password or PIN. They work on this computer only: there is no backup or sync.

A site's passkey can also live on a security key or a phone. `webauthn/` is a small C interface over
[libwebauthn](https://github.com/linux-credentials/libwebauthn) for those; its tests use a security key made of software.
The dialogs that lead through all three are in `src/passkeys/Dialog.vala` and `Flow.vala`.
