/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

public class Passkeys.OfferDialog : Granite.MessageDialog {
    public enum Answer {
        ENABLE,
        SKIP,
        // Closed without choosing
        NONE
    }

    private string parent_window;

    public OfferDialog (string parent_window) {
        Object (
            primary_text: _("Back Up and Sync with Mauborgne?"),
            // The secondary text is read as markup, which the product name's "&" is not
            secondary_text: Markup.escape_text (
                _("Mauborgne Cloud Backup & Sync keeps your passkeys and saved passwords with you:")),
            image_icon: new ThemedIcon ("com.oculusdesktop.keyring.mauborgne"),
            buttons: Gtk.ButtonsType.NONE
        );
        this.parent_window = parent_window;
    }

    private static Gtk.Widget point (string text) {
        var bullet = new Gtk.Label ("•") { valign = Gtk.Align.START };
        var label = new Gtk.Label (text) {
            xalign = 0,
            wrap = true,
            max_width_chars = 50,
            use_markup = true
        };
        var box = new Gtk.Box (Gtk.Orientation.HORIZONTAL, 6);
        box.append (bullet);
        box.append (label);
        return box;
    }

    construct {
        modal = true;
        var link = "<a href=\"https://mauborgne.app\">mauborgne.app</a>";
        var content = new Gtk.Box (Gtk.Orientation.VERTICAL, 6);
        content.append (point (_("Use them on all your computers")));
        content.append (point (_("Get them back on a new computer")));
        content.append (point (_("On Android, share them with your phone using the Mauborgne app from %s").printf (link)));
        var note = new Gtk.Label (_("Cloud Backup is a paid subscription, $10 a year. Mauborgne is installed if you don’t have it. Passkeys already on this computer stay only here.")) {
            xalign = 0,
            wrap = true,
            max_width_chars = 50,
            margin_top = 6
        };
        note.add_css_class (Granite.CssClass.DIM);
        content.append (note);
        custom_bin.append (content);

        add_button (_("Skip"), Gtk.ResponseType.REJECT);
        var enable = add_button (_("Enable"), Gtk.ResponseType.ACCEPT);
        enable.add_css_class (Granite.CssClass.SUGGESTED);
        set_default_response (Gtk.ResponseType.ACCEPT);
    }

    public async Answer ask (Cancellable? cancellable) {
        ((Gtk.Widget) this).realize ();
        var surface = get_surface () as Gdk.Wayland.Toplevel;
        if (surface != null && parent_window.has_prefix ("wayland:")) {
            surface.set_transient_for_exported (parent_window.substring (8));
        }

        var answer = Answer.NONE;
        SourceFunc resume = ask.callback;
        var waker = new Waker ((owned) resume);
        var responses = response.connect ((id) => {
            answer = id == Gtk.ResponseType.ACCEPT ? Answer.ENABLE
                : id == Gtk.ResponseType.REJECT ? Answer.SKIP : Answer.NONE;
            waker.wake ();
        });
        ulong cancels = 0;
        if (cancellable != null) {
            cancels = cancellable.cancelled.connect (() => waker.wake ());
        }
        present ();
        if (cancellable == null || !cancellable.is_cancelled ()) {
            yield;
        }
        disconnect (responses);
        if (cancellable != null) {
            cancellable.disconnect (cancels);
        }
        hide ();
        return answer;
    }
}
