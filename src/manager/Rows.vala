/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

public class Keyring.CollectionRow : Gtk.ListBoxRow {
    public Secret.Collection collection { get; construct; }
    public bool is_login { get; private set; }
    public string label { get; private set; }

    // Nobody knows the security chip's key, so a locked keyring could not be unlocked again by hand
    public bool uses_chip { get; private set; }

    private Granite.ListItem list_item;

    public CollectionRow (Secret.Collection collection) {
        Object (collection: collection);
    }

    construct {
        is_login = collection.get_object_path ().has_suffix ("/login");
        label = is_login ? _("Login") : collection.get_label ();
        list_item = new Granite.ListItem () { text = label };
        child = list_item;
        update ();
    }

    public void update () {
        if (is_login) {
            var credential = Path.build_filename (
                Environment.get_user_config_dir (), "credstore.encrypted", "oo7.keyring-encryption-password"
            );
            uses_chip = FileUtils.test (credential, FileTest.EXISTS);
            list_item.description = uses_chip
                ? _("Opens with this computer’s security chip")
                : _("Opens with your login password");
        } else {
            list_item.description = collection.get_locked () ? _("Locked") : _("Unlocked");
        }
    }
}

public class Keyring.ItemRow : Gtk.ListBoxRow {
    public signal void delete_requested (Secret.Item item);

    public Secret.Item item { get; construct; }

    private string search_text;

    public ItemRow (Secret.Item item) {
        Object (item: item);
    }

    construct {
        var attributes = item.get_attributes ();
        string[] details = {};
        foreach (unowned var key in new string[] { "username", "user", "account", "server", "host", "domain", "service", "application" }) {
            var value = attributes.lookup (key);
            if (value != null && value != "") {
                details += value;
            }
        }
        var description = string.joinv (" · ", details);
        search_text = (item.get_label () + " " + description).casefold ();

        var delete_button = new Gtk.Button.from_icon_name ("edit-delete-symbolic") {
            tooltip_text = _("Delete"),
            valign = Gtk.Align.CENTER
        };
        delete_button.add_css_class ("flat");
        delete_button.clicked.connect (() => delete_requested (item));

        var list_item = new Granite.ListItem () {
            text = item.get_label (),
            description = description,
            hexpand = true
        };

        var box = new Gtk.Box (Gtk.Orientation.HORIZONTAL, 6) { margin_end = 6 };
        box.append (list_item);
        box.append (delete_button);
        child = box;
    }

    public bool matches (string query) {
        return query.casefold () in search_text;
    }
}

public class Keyring.ItemDialog : Granite.Dialog {
    public signal void delete_requested ();

    public Secret.Item item { get; construct; }

    public ItemDialog (Secret.Item item) {
        Object (item: item, modal: true, default_width: 420);
    }

    construct {
        var box = new Gtk.Box (Gtk.Orientation.VERTICAL, 6) { margin_start = 12, margin_end = 12 };
        var heading = new Granite.HeaderLabel (item.get_label ()) { size = Granite.HeaderLabel.Size.H3 };
        box.append (heading);

        var password = new Gtk.PasswordEntry () { show_peek_icon = true, editable = false };
        var copy = new Gtk.Button.from_icon_name ("edit-copy-symbolic") { tooltip_text = _("Copy password") };
        var password_box = new Gtk.Box (Gtk.Orientation.HORIZONTAL, 6);
        password.hexpand = true;
        password_box.append (password);
        password_box.append (copy);
        box.append (new Granite.HeaderLabel (_("Password")));
        box.append (password_box);

        item.get_attributes ().foreach ((key, value) => {
            // Which library stored it is of no use to a person
            if (key.has_prefix ("xdg:")) {
                return;
            }
            box.append (new Granite.HeaderLabel (key.substring (0, 1).up () + key.substring (1)));
            box.append (new Gtk.Label (value) { selectable = true, xalign = 0, wrap = true, wrap_mode = Pango.WrapMode.WORD_CHAR });
        });

        get_content_area ().append (box);

        add_button (_("Delete"), Gtk.ResponseType.REJECT).add_css_class (Granite.CssClass.DESTRUCTIVE);
        var close_button = add_button (_("Close"), Gtk.ResponseType.CLOSE);
        response.connect ((id) => {
            if (id == Gtk.ResponseType.REJECT) {
                delete_requested ();
            }
            destroy ();
        });

        copy.clicked.connect (() => get_clipboard ().set_text (password.text));
        load_secret.begin (password, copy);
        close_button.grab_focus ();
    }

    private async void load_secret (Gtk.PasswordEntry entry, Gtk.Button copy) {
        copy.sensitive = false;
        try {
            yield item.load_secret (null);
            unowned var text = item.get_secret ().get_text ();
            if (text != null) {
                entry.text = text;
                copy.sensitive = true;
            }
        } catch (Error e) {
            warning ("Cannot read the password: %s", e.message);
        }
    }
}
