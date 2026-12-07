/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 *
 * The system password prompter (org.gnome.keyring.SystemPrompter), which oo7-daemon and gcr-ssh-agent call to ask for
 * passwords. Gcr does the protocol; this draws the dialog.
 */

public class Keyring.PromptDialog : Object, Gcr.Prompt {
    public string title { owned get; set construct; default = ""; }
    public string message { owned get; set construct; default = ""; }
    public string description { owned get; set construct; default = ""; }
    public string warning { owned get; set construct; default = ""; }
    public string choice_label { owned get; set construct; default = ""; }
    public string caller_window { owned get; set construct; default = ""; }
    public string continue_label { owned get; set construct; default = ""; }
    public string cancel_label { owned get; set construct; default = ""; }
    public bool choice_chosen { get; set; }
    public bool password_new { get; set; }
    public int password_strength { get { return _password_strength; } }

    private int _password_strength = 0;
    private string? answer = null;
    private Granite.MessageDialog? dialog = null;

    public async Gcr.PromptReply confirm_async (Cancellable? cancellable) throws Error {
        var accepted = yield ask (false, cancellable);
        return accepted ? Gcr.PromptReply.CONTINUE : Gcr.PromptReply.CANCEL;
    }

    public async unowned string password_async (Cancellable? cancellable) throws Error {
        if (!yield ask (true, cancellable)) {
            answer = null;
        }
        return answer;
    }

    public override void prompt_close () {
        if (dialog != null) {
            dialog.response (Gtk.ResponseType.CANCEL);
        }
    }

    private async bool ask (bool with_password, Cancellable? cancellable) {
        // Gcr passes labels with mnemonic underscores, and "OK" says nothing about what will happen
        var accept = continue_label.replace ("_", "");
        if (accept == "" || accept == "OK") {
            accept = with_password ? _("Unlock") : _("Continue");
        }
        var cancel = cancel_label.replace ("_", "");

        dialog = new Granite.MessageDialog (
            message != "" ? message : _("Password required"),
            description,
            new ThemedIcon ("dialog-password"),
            Gtk.ButtonsType.NONE
        ) {
            modal = true
        };
        dialog.add_button (cancel != "" ? cancel : _("Cancel"), Gtk.ResponseType.CANCEL);
        var accept_button = dialog.add_button (accept, Gtk.ResponseType.ACCEPT);
        accept_button.add_css_class (Granite.CssClass.SUGGESTED);
        dialog.default_widget = accept_button;

        Gtk.PasswordEntry? entry = null;
        Gtk.PasswordEntry? repeat = null;
        if (with_password) {
            entry = new Gtk.PasswordEntry () {
                hexpand = true,
                show_peek_icon = true,
                activates_default = true,
                placeholder_text = password_new ? _("New password") : _("Password")
            };
            dialog.custom_bin.append (entry);

            if (password_new) {
                repeat = new Gtk.PasswordEntry () {
                hexpand = true,
                    show_peek_icon = true,
                    activates_default = true,
                    placeholder_text = _("Repeat new password")
                };
                dialog.custom_bin.append (repeat);

                accept_button.sensitive = false;
                entry.changed.connect (() => accept_button.sensitive = entry.text != "" && entry.text == repeat.text);
                repeat.changed.connect (() => accept_button.sensitive = entry.text != "" && entry.text == repeat.text);
            }
        }

        if (warning != "") {
            var warning_label = new Gtk.Label (warning) { wrap = true, max_width_chars = 50, xalign = 0 };
            warning_label.add_css_class (Granite.CssClass.ERROR);
            dialog.custom_bin.append (warning_label);
        }

        if (choice_label != "") {
            var check = new Gtk.CheckButton.with_label (choice_label.replace ("_", "")) { active = choice_chosen };
            check.toggled.connect (() => choice_chosen = check.active);
            dialog.custom_bin.append (check);
        }

        var accepted = false;
        dialog.response.connect ((id) => {
            accepted = id == Gtk.ResponseType.ACCEPT;
            if (accepted && entry != null) {
                answer = entry.text;
                _password_strength = answer == "" ? 0 : 1;
            }
            ask.callback ();
        });

        var cancel_handler = cancellable != null ? cancellable.cancelled.connect (() => prompt_close ()) : 0;
        dialog.present ();
        if (entry != null) {
            entry.grab_focus ();
        }
        yield;

        if (cancel_handler != 0) {
            cancellable.disconnect (cancel_handler);
        }
        dialog.destroy ();
        dialog = null;
        return accepted;
    }
}

public class Keyring.PrompterApp : Gtk.Application {
    private Gcr.SystemPrompter prompter;
    private uint idle_timeout = 0;

    public PrompterApp () {
        Object (application_id: "com.oculusdesktop.keyring.prompter", flags: ApplicationFlags.NON_UNIQUE);
    }

    protected override void startup () {
        base.startup ();
        Granite.init ();
        hold ();

        prompter = new Gcr.SystemPrompter (Gcr.SystemPrompterMode.SINGLE, typeof (PromptDialog));
        prompter.notify["prompting"].connect (restart_idle_timeout);

        try {
            var connection = Bus.get_sync (BusType.SESSION);
            prompter.register (connection);
            Bus.own_name_on_connection (
                connection, "org.gnome.keyring.SystemPrompter", BusNameOwnerFlags.NONE, null, () => quit ()
            );
        } catch (Error e) {
            critical ("Cannot reach the session bus: %s", e.message);
            quit ();
        }
        restart_idle_timeout ();
    }

    protected override void activate () {
    }

    // D-Bus starts this again when needed, so don't stay around
    private void restart_idle_timeout () {
        if (idle_timeout != 0) {
            Source.remove (idle_timeout);
            idle_timeout = 0;
        }
        if (!prompter.prompting) {
            idle_timeout = Timeout.add_seconds (60, () => {
                idle_timeout = 0;
                prompter.unregister (false);
                quit ();
                return Source.REMOVE;
            });
        }
    }

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");
        return new PrompterApp ().run (args);
    }
}
