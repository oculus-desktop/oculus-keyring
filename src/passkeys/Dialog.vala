/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// One way to go on: an account on this computer, a security key or a phone
public class Passkeys.Choice : Object {
    public string title { get; construct; }
    public string subtitle { get; construct; }
    public string icon { get; construct; }

    public Choice (string title, string subtitle, string icon) {
        Object (title: title, subtitle: subtitle, icon: icon);
    }
}

// The one window of a request, attached to the browser's. Each step replaces what it shows.
public class Passkeys.Dialog : Granite.MessageDialog {
    // A row was chosen, counted from 0
    public signal void picked (uint index);
    public signal void pin_entered (string pin);
    // Cancel, Close, Escape or the window closed
    public signal void dismissed ();

    private const int MINIMUM_PIN = 4;
    // The list of places and the QR code's sheet: they end where the buttons do
    private const int WIDTH = 360;

    private string parent_window;
    private Gtk.Box content;
    private Gtk.Button cancel_button;
    private Gtk.Button accept_button;
    private Gtk.PasswordEntry? entry = null;
    private Gtk.PasswordEntry? repeat = null;

    public Dialog (string parent_window) {
        Object (
            primary_text: "",
            secondary_text: "",
            image_icon: new ThemedIcon ("dialog-password"),
            buttons: Gtk.ButtonsType.NONE
        );
        this.parent_window = parent_window;
    }

    static construct {
        var display = Gdk.Display.get_default ();
        if (display != null) {
            var css = new Gtk.CssProvider ();
            css.load_from_string (".qr-sheet { background: white; }");
            Gtk.StyleContext.add_provider_for_display (display, css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
        }
    }

    construct {
        modal = true;
        content = new Gtk.Box (Gtk.Orientation.VERTICAL, 6);
        custom_bin.append (content);
        cancel_button = (Gtk.Button) add_button (_("Cancel"), Gtk.ResponseType.CANCEL);
        accept_button = (Gtk.Button) add_button (_("Continue"), Gtk.ResponseType.ACCEPT);
        accept_button.add_css_class (Granite.CssClass.SUGGESTED);
        set_default_response (Gtk.ResponseType.ACCEPT);

        response.connect ((id) => {
            if (id == Gtk.ResponseType.ACCEPT) {
                accept ();
            } else {
                hide ();
                dismissed ();
            }
        });
        // Closing is dismissing, and the window is used again
        close_request.connect (() => {
            response (Gtk.ResponseType.CANCEL);
            return true;
        });
    }

    private void step (string primary, string secondary, bool can_accept = false) {
        primary_text = primary;
        secondary_text = secondary;
        entry = null;
        repeat = null;
        for (var child = content.get_first_child (); child != null; child = content.get_first_child ()) {
            content.remove (child);
        }
        cancel_button.label = _("Cancel");
        accept_button.visible = can_accept;
        accept_button.sensitive = true;
    }

    private void show_up () {
        if (!visible) {
            ((Gtk.Widget) this).realize ();
            var surface = get_surface () as Gdk.Wayland.Toplevel;
            if (surface != null && parent_window.has_prefix ("wayland:")) {
                surface.set_transient_for_exported (parent_window.substring (8));
            }
            present ();
        }
    }

    public void show_choices (string primary, string secondary, GenericArray<Choice> choices) {
        step (primary, secondary);
        var list = new Gtk.ListBox () {
            selection_mode = Gtk.SelectionMode.NONE,
            show_separators = true,
            overflow = Gtk.Overflow.HIDDEN,
            width_request = WIDTH,
            margin_top = 6
        };
        list.add_css_class ("rich-list");
        list.add_css_class (Granite.CssClass.CARD);
        foreach (var choice in choices.data) {
            var image = new Gtk.Image.from_icon_name (choice.icon) {
                pixel_size = 32
            };
            var title = new Gtk.Label (choice.title) {
                xalign = 0,
                ellipsize = Pango.EllipsizeMode.END
            };
            var subtitle = new Gtk.Label (choice.subtitle) {
                xalign = 0,
                ellipsize = Pango.EllipsizeMode.END
            };
            subtitle.add_css_class (Granite.CssClass.DIM);
            subtitle.add_css_class (Granite.CssClass.SMALL);
            var labels = new Gtk.Box (Gtk.Orientation.VERTICAL, 3) {
                hexpand = true,
                valign = Gtk.Align.CENTER
            };
            labels.append (title);
            labels.append (subtitle);
            var box = new Gtk.Box (Gtk.Orientation.HORIZONTAL, 12) {
                margin_top = 6,
                margin_bottom = 6,
                margin_start = 6,
                margin_end = 6
            };
            box.append (image);
            box.append (labels);
            box.append (new Gtk.Image.from_icon_name ("pan-end-symbolic"));
            list.append (new Gtk.ListBoxRow () { child = box });
        }
        list.row_activated.connect (on_row_activated);
        content.append (list);
        show_up ();
        // Else the title takes the focus, selected
        var first = list.get_row_at_index (0);
        if (first != null) {
            first.grab_focus ();
        }
    }

    private void on_row_activated (Gtk.ListBoxRow row) {
        picked (row.get_index ());
    }

    public void show_waiting (string primary, string secondary) {
        step (primary, secondary);
        content.append (new Gtk.Spinner () { spinning = true, width_request = 32, height_request = 32 });
        show_up ();
        cancel_button.grab_focus ();
    }

    // new_pin: typed twice, to set it
    public void show_pin (string primary, string secondary, bool new_pin) {
        step (primary, secondary, true);
        accept_button.label = new_pin ? _("Set PIN") : _("Continue");
        entry = new Gtk.PasswordEntry () {
            show_peek_icon = true,
            activates_default = true,
            placeholder_text = new_pin ? _("New PIN") : _("PIN")
        };
        content.append (entry);
        entry.changed.connect (check_pin);
        if (new_pin) {
            repeat = new Gtk.PasswordEntry () {
                show_peek_icon = true,
                activates_default = true,
                placeholder_text = _("Repeat the PIN")
            };
            content.append (repeat);
            repeat.changed.connect (check_pin);
        }
        check_pin ();
        show_up ();
        entry.grab_focus ();
    }

    private void check_pin () {
        accept_button.sensitive =
            entry.text.char_count () >= MINIMUM_PIN && (repeat == null || repeat.text == entry.text);
    }

    private void accept () {
        if (entry != null && accept_button.sensitive) {
            var pin = entry.text;
            show_waiting (primary_text, _("Checking the PIN…"));
            pin_entered (pin);
        }
    }

    public void show_qr (string primary, string secondary, string data) {
        step (primary, secondary);
        var texture = QrCode.texture (data);
        if (texture != null) {
            // A white sheet from the text's edge to the buttons', with the code in its middle
            var sheet = new Gtk.Box (Gtk.Orientation.VERTICAL, 0) {
                width_request = WIDTH,
                margin_top = 6
            };
            sheet.add_css_class (Granite.CssClass.CARD);
            sheet.add_css_class ("qr-sheet");
            // At its own size, so that the modules stay sharp
            var code = new Gtk.Image.from_paintable (texture) {
                pixel_size = texture.width,
                halign = Gtk.Align.CENTER
            };
            code.update_property (Gtk.AccessibleProperty.LABEL, _("QR code for your phone to scan"), -1);
            sheet.append (code);
            content.append (sheet);
        }
        show_up ();
        cancel_button.grab_focus ();
    }

    // Something to read before going
    public void show_message (string primary, string secondary) {
        step (primary, secondary);
        cancel_button.label = _("Close");
        show_up ();
        cancel_button.grab_focus ();
    }
}
