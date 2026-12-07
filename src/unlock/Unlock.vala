/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 *
 * Shown at login when the login password no longer opens the saved passwords. The work is done by the
 * `oculus-keyring hold` process the PAM hook left behind; this only asks and passes the answer on.
 */

public class Keyring.UnlockApp : Gtk.Application {
    private string run_dir;

    public UnlockApp () {
        Object (application_id: "com.oculusdesktop.keyring.unlock", flags: ApplicationFlags.DEFAULT_FLAGS);
    }

    construct {
        var dir = Environment.get_variable ("OCULUS_KEYRING_RUN_DIR");
        run_dir = dir ?? "/run/oculus-keyring/%u".printf ((uint) Posix.getuid ());
    }

    protected override void startup () {
        base.startup ();
        Granite.init ();
    }

    protected override void activate () {
        if (active_window != null) {
            active_window.present ();
            return;
        }
        // The socket only exists when there is something to ask
        if (!FileUtils.test (Path.build_filename (run_dir, "sock"), FileTest.EXISTS)) {
            return;
        }

        string state = "";
        try {
            FileUtils.get_contents (Path.build_filename (run_dir, "state"), out state);
        } catch (Error e) {
            warning ("Cannot read the keyring state: %s", e.message);
        }

        if (state.strip () == "unreadable") {
            show_unreadable ();
        } else {
            show_mismatch ();
        }
    }

    private void show_mismatch () {
        var dialog = new Granite.MessageDialog (
            _("Enter your previous password"),
            _("Your login password has changed, but your saved passwords are still locked with the previous one."),
            new ThemedIcon ("com.oculusdesktop.keyring"),
            Gtk.ButtonsType.NONE
        );
        var forgot = dialog.add_button (_("Forgot Password…"), Gtk.ResponseType.REJECT);
        dialog.add_button (_("Not Now"), Gtk.ResponseType.CANCEL);
        var unlock_button = dialog.add_button (_("Unlock"), Gtk.ResponseType.ACCEPT);
        unlock_button.add_css_class (Granite.CssClass.SUGGESTED);
        unlock_button.sensitive = false;
        dialog.default_widget = unlock_button;

        var entry = new Gtk.PasswordEntry () {
            show_peek_icon = true,
            hexpand = true,
            activates_default = true,
            placeholder_text = _("Previous password")
        };
        var error_label = new Gtk.Label ("") { wrap = true, max_width_chars = 50, xalign = 0, visible = false };
        error_label.add_css_class (Granite.CssClass.ERROR);
        entry.changed.connect (() => unlock_button.sensitive = entry.text != "");
        dialog.custom_bin.append (entry);
        dialog.custom_bin.append (error_label);

        dialog.response.connect ((id) => {
            if (id == Gtk.ResponseType.ACCEPT) {
                dialog.sensitive = false;
                send.begin ("unlock", entry.text, (obj, res) => {
                    var reply = send.end (res);
                    dialog.sensitive = true;
                    if (reply == "ok") {
                        finish.begin (dialog);
                        return;
                    }
                    error_label.label = reply == "wrong"
                        ? _("That password didn’t unlock your saved passwords. Try again.")
                        : _("Couldn’t unlock. Log out and back in to try again.");
                    error_label.visible = true;
                    entry.grab_focus ();
                });
            } else if (id == Gtk.ResponseType.REJECT) {
                confirm_reset (dialog);
            } else {
                dismiss (dialog);
            }
        });

        forgot.tooltip_text = _("Start over with an empty keyring");
        add_window (dialog);
        dialog.present ();
        entry.grab_focus ();
    }

    private void confirm_reset (Gtk.Window parent) {
        var confirm = new Granite.MessageDialog (
            _("Start a new keyring?"),
            _("Apps will ask you to sign in again. Your old keyring is kept in your home folder."),
            new ThemedIcon ("com.oculusdesktop.keyring"),
            Gtk.ButtonsType.CANCEL
        ) {
            transient_for = parent,
            modal = true
        };
        confirm.add_button (_("Start New Keyring"), Gtk.ResponseType.ACCEPT).add_css_class (Granite.CssClass.DESTRUCTIVE);
        confirm.response.connect ((id) => {
            confirm.destroy ();
            if (id == Gtk.ResponseType.ACCEPT) {
                reset.begin (parent);
            }
        });
        confirm.present ();
    }

    private void show_unreadable () {
        var dialog = new Granite.MessageDialog (
            _("Your saved passwords can’t be opened on this computer"),
            _("They were protected by a security chip that has since been reset or replaced. You can start a new keyring; the old one is kept in your home folder."),
            new ThemedIcon ("com.oculusdesktop.keyring"),
            Gtk.ButtonsType.NONE
        );
        var later = dialog.add_button (_("Not Now"), Gtk.ResponseType.CANCEL);
        dialog.add_button (_("Start New Keyring"), Gtk.ResponseType.ACCEPT).add_css_class (Granite.CssClass.DESTRUCTIVE);
        dialog.response.connect ((id) => {
            if (id == Gtk.ResponseType.ACCEPT) {
                reset.begin (dialog);
            } else {
                dismiss (dialog);
            }
        });
        add_window (dialog);
        dialog.present ();
        later.grab_focus ();
    }

    private async void reset (Gtk.Window dialog) {
        yield send ("reset", "");
        yield finish (dialog);
    }

    private void dismiss (Gtk.Window dialog) {
        send.begin ("dismiss", "", () => dialog.destroy ());
    }

    // Have oo7-daemon reread the keyring
    private async void finish (Gtk.Window dialog) {
        dialog.visible = false;
        try {
            var restart = new Subprocess (SubprocessFlags.NONE, "systemctl", "--user", "restart", "oo7-daemon.service");
            yield restart.wait_async ();
        } catch (Error e) {
            warning ("Cannot restart oo7-daemon: %s", e.message);
        }
        dialog.destroy ();
    }

    private async string send (string command, string payload) {
        try {
            var address = new UnixSocketAddress (Path.build_filename (run_dir, "sock"));
            var connection = yield new SocketClient ().connect_async (address);
            var request = command + "\n" + payload;
            yield connection.output_stream.write_all_async (request.data, Priority.DEFAULT, null, null);
            connection.socket.shutdown (false, true);

            var buffer = new uint8[32];
            var length = yield connection.input_stream.read_async (buffer);
            return ((string) buffer).substring (0, length);
        } catch (Error e) {
            warning ("Cannot reach the keyring helper: %s", e.message);
            return "error";
        }
    }

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");
        return new UnlockApp ().run (args);
    }
}
