/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

public class Keyring.MainWindow : Gtk.ApplicationWindow {
    private Secret.Service? service = null;
    private Secret.Collection? collection = null;

    private Gtk.ListBox collections_list;
    private Gtk.ListBox items_list;
    private Gtk.Stack stack;
    private Gtk.SearchEntry search_entry;
    private Gtk.Button lock_button;
    private Gtk.Button password_button;
    private Gtk.Label title_label;
    private Granite.Placeholder locked_placeholder;
    private Granite.Placeholder empty_placeholder;
    private Granite.Toast toast;
    private SimpleAction lock_action;

    // Deleted on screen, removed for real once the Undo toast goes away
    private Secret.Item? pending_delete = null;

    public MainWindow (Gtk.Application application) {
        Object (application: application, title: _("Keyring"));
    }

    construct {
        collections_list = new Gtk.ListBox () { selection_mode = Gtk.SelectionMode.BROWSE, vexpand = true };
        collections_list.row_selected.connect ((row) => {
            collection = row != null ? ((CollectionRow) row).collection : null;
            show_collection.begin ();
        });

        var sidebar_header = new Gtk.HeaderBar () { show_title_buttons = false, title_widget = new Gtk.Label ("") };
        sidebar_header.add_css_class ("flat");
        sidebar_header.pack_start (new Gtk.WindowControls (Gtk.PackType.START));

        var sidebar = new Gtk.Box (Gtk.Orientation.VERTICAL, 0);
        Marble.Flat.sidebar (sidebar);
        sidebar.append (sidebar_header);
        sidebar.append (new Gtk.ScrolledWindow () {
            child = collections_list,
            hscrollbar_policy = Gtk.PolicyType.NEVER
        });

        search_entry = new Gtk.SearchEntry () {
            placeholder_text = _("Search Passwords"),
            valign = Gtk.Align.CENTER
        };
        search_entry.search_changed.connect (() => {
            items_list.invalidate_filter ();
            update_page ();
        });

        lock_button = new Gtk.Button.from_icon_name ("changes-prevent-symbolic");
        lock_button.clicked.connect (() => toggle_lock.begin ());

        password_button = new Gtk.Button.from_icon_name ("dialog-password-symbolic") {
            tooltip_text = _("Change keyring password…")
        };
        password_button.clicked.connect (() => change_password.begin ());

        title_label = new Gtk.Label ("");
        title_label.add_css_class ("title");

        var header = new Gtk.HeaderBar () { show_title_buttons = false, title_widget = title_label };
        header.add_css_class ("flat");
        header.pack_end (new Gtk.WindowControls (Gtk.PackType.END));
        var menu = new Menu ();
        menu.append (_("Preferences"), "win.preferences");
        header.pack_end (new Gtk.MenuButton () {
            icon_name = "open-menu-symbolic",
            menu_model = menu,
            primary = true,
            tooltip_text = _("Menu")
        });
        var preferences = new SimpleAction ("preferences", null);
        preferences.activate.connect (() => new Preferences ().present (this));
        add_action (preferences);
        header.pack_end (search_entry);
        header.pack_end (password_button);
        header.pack_end (lock_button);

        items_list = new Gtk.ListBox () { selection_mode = Gtk.SelectionMode.SINGLE, vexpand = true };
        items_list.set_filter_func ((row) => {
            var item_row = (ItemRow) row;
            return item_row.item != pending_delete && item_row.matches (search_entry.text);
        });
        items_list.row_activated.connect ((row) => open_item (((ItemRow) row).item));

        var key_controller = new Gtk.EventControllerKey () { propagation_phase = Gtk.PropagationPhase.CAPTURE };
        key_controller.key_pressed.connect ((keyval) => {
            // Focus can be on the row or on something inside it
            var focused = get_focus ();
            var row = focused as ItemRow ?? (focused != null ? (ItemRow?) focused.get_ancestor (typeof (ItemRow)) : null);
            if (keyval == Gdk.Key.Delete && row != null) {
                delete_item (row.item);
                return true;
            }
            return false;
        });
        items_list.add_controller (key_controller);

        locked_placeholder = new Granite.Placeholder (_("This keyring is locked")) {
            description = _("Unlock it to see its passwords."),
            icon = new ThemedIcon ("changes-prevent")
        };
        locked_placeholder.append_button (
            new ThemedIcon ("changes-allow"), _("Unlock Keyring"), _("Enter the keyring’s password.")
        ).clicked.connect (() => toggle_lock.begin ());

        empty_placeholder = new Granite.Placeholder (_("No saved passwords")) {
            description = _("Passwords that apps save for you appear here."),
            icon = new ThemedIcon ("com.oculusdesktop.keyring")
        };

        var no_results = new Granite.Placeholder (_("No passwords found")) {
            description = _("Try a different search."),
            icon = new ThemedIcon ("edit-find")
        };

        var error_placeholder = new Granite.Placeholder (_("Saved passwords are unavailable")) {
            description = _("The keyring service didn’t respond. Log out and back in, then try again."),
            icon = new ThemedIcon ("dialog-error")
        };

        stack = new Gtk.Stack ();
        stack.add_named (new Gtk.ScrolledWindow () { child = items_list }, "items");
        stack.add_named (locked_placeholder, "locked");
        stack.add_named (empty_placeholder, "empty");
        stack.add_named (no_results, "no-results");
        stack.add_named (error_placeholder, "error");

        toast = new Granite.Toast ("");
        toast.set_default_action (_("Undo"));
        toast.default_action.connect (() => undo_delete ());
        toast.dismissed.connect (() => commit_delete.begin ());

        var overlay = new Gtk.Overlay () { child = stack, vexpand = true };
        overlay.add_overlay (toast);

        var content = new Gtk.Box (Gtk.Orientation.VERTICAL, 0);
        content.add_css_class ("view");
        content.append (header);
        content.append (overlay);
        // A flat window, which Stained Glass turns to glass
        Marble.Flat.page (content);

        var paned = new Gtk.Paned (Gtk.Orientation.HORIZONTAL) {
            start_child = sidebar,
            end_child = content,
            shrink_start_child = false,
            shrink_end_child = false,
            resize_start_child = false
        };
        child = paned;
        titlebar = new Gtk.Grid () { visible = false };
        new Settings ("com.oculusdesktop.keyring").bind ("sidebar-width", paned, "position", SettingsBindFlags.DEFAULT);

        var search_action = new SimpleAction ("search", null);
        search_action.activate.connect (() => search_entry.grab_focus ());
        add_action (search_action);

        var undo_action = new SimpleAction ("undo", null);
        undo_action.activate.connect (() => undo_delete ());
        add_action (undo_action);

        lock_action = new SimpleAction ("lock", null);
        lock_action.activate.connect (() => toggle_lock.begin ());
        add_action (lock_action);

        close_request.connect (() => {
            if (pending_delete == null) {
                return false;
            }
            commit_delete.begin ((obj, res) => {
                commit_delete.end (res);
                destroy ();
            });
            visible = false;
            return true;
        });

        load.begin ();
    }

    private async void load () {
        try {
            service = yield Secret.Service.get (Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS, null);
            fill_collections ();
            service.notify["collections"].connect (() => fill_collections ());
        } catch (Error e) {
            warning ("Cannot connect to the secret service: %s", e.message);
            stack.visible_child_name = "error";
            lock_button.sensitive = password_button.sensitive = search_entry.sensitive = false;
        }
    }

    private void fill_collections () {
        var selected = collection != null ? collection.get_object_path () : null;
        collections_list.remove_all ();

        CollectionRow? to_select = null;
        foreach (var each in service.get_collections ()) {
            // The session collection holds temporary secrets that are gone at logout
            if (each.get_object_path ().has_suffix ("/session")) {
                continue;
            }
            var row = new CollectionRow (each);
            collections_list.append (row);
            if (each.get_object_path () == selected || (to_select == null && row.is_login)) {
                to_select = row;
            }
        }
        collections_list.select_row (to_select != null ? (Gtk.ListBoxRow) to_select : collections_list.get_row_at_index (0));
    }

    private async void show_collection () {
        yield commit_delete ();
        items_list.remove_all ();
        if (collection == null) {
            update_page ();
            return;
        }

        var row = (CollectionRow) collections_list.get_selected_row ();
        title_label.label = row.label;
        title = row.label;

        if (!collection.get_locked ()) {
            try {
                yield collection.load_items (null);
                var items = collection.get_items ();
                items.sort ((a, b) => a.get_label ().collate (b.get_label ()));
                foreach (var item in items) {
                    var item_row = new ItemRow (item);
                    item_row.delete_requested.connect ((to_delete) => delete_item (to_delete));
                    items_list.append (item_row);
                }
            } catch (Error e) {
                warning ("Cannot list passwords: %s", e.message);
            }
        }
        update_page ();
    }

    private void update_page () {
        if (service == null || collection == null) {
            return;
        }

        var locked = collection.get_locked ();
        var row = (CollectionRow?) collections_list.get_selected_row ();
        lock_button.icon_name = locked ? "changes-allow-symbolic" : "changes-prevent-symbolic";
        lock_button.tooltip_markup = Granite.markup_accel_tooltip (
            { "<Control>l" }, locked ? _("Unlock keyring") : _("Lock keyring")
        );
        // The login keyring follows the login password or the security chip
        password_button.visible = row != null && !row.is_login;
        var can_lock = locked || (row != null && !row.uses_chip);
        lock_button.visible = can_lock;
        lock_action.set_enabled (can_lock);
        search_entry.sensitive = !locked;

        var total = 0;
        var shown = 0;
        for (var child = items_list.get_first_child (); child != null; child = child.get_next_sibling ()) {
            var item_row = child as ItemRow;
            if (item_row == null || item_row.item == pending_delete) {
                continue;
            }
            total++;
            if (item_row.matches (search_entry.text)) {
                shown++;
            }
        }

        if (locked) {
            stack.visible_child_name = "locked";
        } else if (total == 0) {
            stack.visible_child_name = "empty";
        } else if (shown == 0) {
            stack.visible_child_name = "no-results";
        } else {
            stack.visible_child_name = "items";
        }
    }

    private async void toggle_lock () {
        if (service == null || collection == null) {
            return;
        }
        var objects = new List<DBusProxy> ();
        objects.append (collection);
        try {
            List<DBusProxy> changed;
            if (collection.get_locked ()) {
                yield service.unlock (objects, null, out changed);
            } else {
                yield commit_delete ();
                yield service.lock (objects, null, out changed);
            }
        } catch (Error e) {
            warning ("Cannot lock or unlock: %s", e.message);
        }
        ((CollectionRow) collections_list.get_selected_row ()).update ();
        yield show_collection ();
    }

    // oo7 and gnome-keyring share this interface; the password itself is asked by the system prompter
    private async void change_password () {
        try {
            var bus = yield Bus.get (BusType.SESSION);
            var reply = yield bus.call (
                "org.freedesktop.secrets", "/org/freedesktop/secrets",
                "org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface", "ChangeWithPrompt",
                new Variant ("(o)", collection.get_object_path ()), new VariantType ("(o)"), DBusCallFlags.NONE, -1
            );
            string prompt;
            reply.get ("(o)", out prompt);
            yield bus.call (
                "org.freedesktop.secrets", prompt, "org.freedesktop.Secret.Prompt", "Prompt",
                new Variant ("(s)", ""), null, DBusCallFlags.NONE, -1
            );
        } catch (Error e) {
            var dialog = new Granite.MessageDialog.with_image_from_icon_name (
                _("Couldn’t change the keyring password"),
                _("Unlock the keyring and try again."),
                "dialog-error"
            ) {
                transient_for = this,
                modal = true
            };
            dialog.show_error_details (e.message);
            dialog.response.connect (() => dialog.destroy ());
            dialog.present ();
        }
    }

    private void open_item (Secret.Item item) {
        var dialog = new ItemDialog (item) { transient_for = this };
        dialog.delete_requested.connect (() => delete_item (item));
        dialog.present ();
    }

    private void delete_item (Secret.Item item) {
        commit_delete.begin ((obj, res) => {
            commit_delete.end (res);
            pending_delete = item;
            items_list.invalidate_filter ();
            update_page ();
            toast.title = _("“%s” was deleted").printf (item.get_label ());
            toast.send_notification ();
        });
    }

    private void undo_delete () {
        if (pending_delete == null) {
            return;
        }
        pending_delete = null;
        toast.withdraw ();
        items_list.invalidate_filter ();
        update_page ();
    }

    private async void commit_delete () {
        var item = pending_delete;
        if (item == null) {
            return;
        }
        pending_delete = null;
        try {
            yield item.delete (null);
        } catch (Error e) {
            warning ("Cannot delete the password: %s", e.message);
            items_list.invalidate_filter ();
            return;
        }
        for (var child = items_list.get_first_child (); child != null; child = child.get_next_sibling ()) {
            var row = child as ItemRow;
            if (row != null && row.item == item) {
                items_list.remove (row);
                break;
            }
        }
        update_page ();
    }
}
