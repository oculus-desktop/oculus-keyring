/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// The keyring's preferences. The choice to sync belongs to oculus-passkeys, which also installs Mauborgne for it.
public class Keyring.Preferences : Adw.Dialog {
    private const string NAME = "com.oculusdesktop.KeyringCloudSync";
    private const string PATH = "/com/oculusdesktop/KeyringCloudSync";
    private const string MAUBORGNE = "io.github.jhaygood86.mauborgne.desktop";

    private Adw.SwitchRow sync_row;
    private Adw.ActionRow open_row;
    private DBusProxy? proxy = null;
    // While the switch is being set from the service, not by the person
    private bool showing = false;

    construct {
        title = _("Preferences");
        content_width = 520;
        content_height = 360;

        sync_row = new Adw.SwitchRow () {
            title = _("Sync Passkeys and Passwords with Mauborgne"),
            sensitive = false
        };
        open_row = new Adw.ActionRow () {
            title = _("Open Mauborgne"),
            activatable = true,
            visible = false
        };
        open_row.add_suffix (new Gtk.Image.from_icon_name ("external-link-symbolic"));

        var group = new Adw.PreferencesGroup () { title = _("Mauborgne") };
        group.add (sync_row);
        group.add (open_row);
        var page = new Adw.PreferencesPage ();
        page.add (group);

        // One switch needs no search
        var view = new Marble.SettingsView () { title = _("Preferences"), searchable = false };
        view.add_page (page, "general", _("General"));
        child = view;

        show_state (false);
        sync_row.notify["active"].connect (() => {
            if (!showing) {
                change.begin (sync_row.active);
            }
        });
        open_row.activated.connect (open_mauborgne);
        connect_service.begin ();
    }

    private void show_state (bool enabled) {
        showing = true;
        sync_row.active = enabled;
        sync_row.subtitle = enabled
            ? _("On. New passkeys and saved passwords go to Mauborgne")
            : _("Use them on your other computers and your phone");
        open_row.visible = enabled;
        showing = false;
    }

    private bool enabled () {
        var value = proxy.get_cached_property ("Enabled");
        return value != null && value.get_boolean ();
    }

    private async void connect_service () {
        try {
            proxy = yield new DBusProxy.for_bus (BusType.SESSION, DBusProxyFlags.NONE, null, NAME, PATH,
                                                 "com.oculusdesktop.KeyringCloudSync1");
        } catch (Error e) {
            warning ("Could not reach the sync service: %s", e.message);
            return;
        }
        if (proxy.get_cached_property ("Enabled") == null) {
            sync_row.subtitle = _("Syncing is not available");
            return;
        }
        proxy.g_properties_changed.connect (() => show_state (enabled ()));
        show_state (enabled ());
        sync_row.sensitive = true;
    }

    // The handle that other programs' dialogs attach to, or "" where there is none
    private async string window_handle () {
        var window = root as Gtk.Window;
        var surface = window != null ? window.get_surface () as Gdk.Wayland.Toplevel : null;
        if (surface == null) {
            return "";
        }
        var handle = "";
        SourceFunc resume = window_handle.callback;
        if (surface.export_handle ((toplevel, exported) => {
            handle = "wayland:" + exported;
            Idle.add ((owned) resume);
        })) {
            yield;
        }
        return handle;
    }

    private async void change (bool wanted) {
        sync_row.sensitive = false;
        if (wanted) {
            sync_row.subtitle = _("Setting up Mauborgne…");
        }
        var parent = yield window_handle ();
        try {
            // Installing and setting up wait on the person
            var reply = yield proxy.call ("SetEnabled", new Variant ("(bs)", wanted, parent), DBusCallFlags.NONE,
                                          int.MAX, null);
            show_state (reply.get_child_value (0).get_boolean ());
        } catch (Error e) {
            DBusError.strip_remote_error (e);
            warning ("Could not change syncing: %s", e.message);
            show_state (enabled ());
            sync_row.subtitle = _("Mauborgne could not be set up");
        }
        sync_row.sensitive = true;
    }

    private void open_mauborgne () {
        var app = new DesktopAppInfo (MAUBORGNE);
        try {
            if (app != null) {
                app.launch (null, get_display ().get_app_launch_context ());
            }
        } catch (Error e) {
            warning ("Could not open Mauborgne: %s", e.message);
        }
    }
}
