/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

/* Whether passkeys and passwords are kept in Mauborgne: the one setting, the offer to turn it on, and turning it on,
 * which installs Mauborgne if need be. The keyring app and Oculus Web switch it through here. */
[DBus (name = "com.oculusdesktop.KeyringCloudSync1")]
public class Passkeys.CloudSync : Object {
    public const string BUS_NAME = "com.oculusdesktop.KeyringCloudSync";
    public const string OBJECT_PATH = "/com/oculusdesktop/KeyringCloudSync";
    private const string SOFTWARE = "com.oculusdesktop.software";
    private const string WEB = "com.oculusdesktop.web";
    private const string SKIPPED = "mauborgne-offer-skipped";
    private const string SYNC = "mauborgne-sync";

    private DBusConnection bus;
    private Settings settings;
    private Mauborgne mauborgne;
    // Dismissed or failed: not offered again until the next login
    private bool put_off = false;
    private bool busy = false;
    // Where callers are looked up
    [DBus (visible = false)]
    public string proc = "/proc";

    [DBus (visible = false)]
    public CloudSync (DBusConnection bus, Settings settings) {
        this.bus = bus;
        this.settings = settings;
        mauborgne = new Mauborgne (bus);
        settings.changed[SYNC].connect (announce);
        // GSettings only reports changes to keys that were read
        settings.get_boolean (SYNC);
    }

    public bool enabled {
        get { return settings.get_boolean (SYNC); }
    }

    private void announce () {
        var changed = new VariantBuilder (new VariantType ("a{sv}"));
        changed.add ("{sv}", "Enabled", new Variant.boolean (enabled));
        try {
            bus.emit_signal (null, OBJECT_PATH, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                             new Variant ("(sa{sv}@as)", "com.oculusdesktop.KeyringCloudSync1", changed,
                                          new Variant.strv ({})));
        } catch (GLib.Error e) {
            warning ("Could not tell of the change: %s", e.message);
        }
    }

    // The keyring app and the system's own programs, and of the apps in a sandbox only Oculus Web
    [DBus (visible = false)]
    public async void check_caller (string sender) throws GLib.Error {
        var reply = yield bus.call (
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID",
            new Variant ("(s)", sender), new VariantType ("(u)"), DBusCallFlags.NONE, -1
        );
        var info = "%s/%u/root/.flatpak-info".printf (proc, reply.get_child_value (0).get_uint32 ());
        if (!FileUtils.test (info, FileTest.EXISTS)) {
            return;
        }
        var file = new KeyFile ();
        file.load_from_file (info, KeyFileFlags.NONE);
        if (file.get_string ("Application", "name") != WEB) {
            throw new DBusError.ACCESS_DENIED ("This app may not change where passwords are kept");
        }
    }

    [DBus (visible = false)]
    public virtual OfferDialog create_dialog (string parent_window) throws GLib.Error {
        if (Gdk.Display.get_default () == null) {
            throw new Passkeys.Error.NOT_ALLOWED ("There is no display to ask on");
        }
        return new OfferDialog (parent_window);
    }

    // Asks once whether to sync, unless it is on or was skipped. True if it is on afterwards.
    public async bool offer (string parent_window, BusName sender) throws GLib.Error {
        yield check_caller (sender);
        return yield consider (parent_window, null);
    }

    public async bool set_enabled (bool enabled, string parent_window, BusName sender) throws GLib.Error {
        yield check_caller (sender);
        if (!enabled) {
            settings.set_boolean (SYNC, false);
            return false;
        }
        if (busy || this.enabled) {
            return this.enabled;
        }
        busy = true;
        try {
            return yield enable (parent_window, null);
        } finally {
            busy = false;
        }
    }

    [DBus (visible = false)]
    public async bool consider (string parent_window, Cancellable? cancellable) throws GLib.Error {
        if (enabled || busy || put_off || settings.get_boolean (SKIPPED)) {
            return enabled;
        }
        busy = true;
        try {
            var dialog = create_dialog (parent_window);
            var answer = yield dialog.ask (cancellable);
            dialog.destroy ();
            if (answer == OfferDialog.Answer.SKIP) {
                settings.set_boolean (SKIPPED, true);
                return false;
            }
            put_off = true;
            if (answer != OfferDialog.Answer.ENABLE) {
                return false;
            }
            try {
                return yield enable (parent_window, cancellable);
            } catch (GLib.Error e) {
                if (e is IOError.CANCELLED) {
                    throw e;
                }
                warning ("Could not turn on syncing: %s", e.message);
                DBusError.strip_remote_error (e);
                yield tell_failed (parent_window, e.message, cancellable);
                return false;
            }
        } finally {
            busy = false;
        }
    }

    [DBus (visible = false)]
    public virtual void tell_to_update (string parent_window) {
        if (Gdk.Display.get_default () != null) {
            message (parent_window, _("Mauborgne Needs an Update"),
                     _("Update Mauborgne in Software, then turn on syncing again."));
        }
    }

    // Returns once the person has read it, so that what comes next doesn't cover it
    private async void tell_failed (string parent_window, string why, Cancellable? cancellable) {
        if (Gdk.Display.get_default () == null) {
            return;
        }
        var dialog = message (parent_window, _("Syncing Isn’t On"), why);
        var closed = dialog.response.connect (() => Idle.add (tell_failed.callback));
        var cancelled = cancellable == null ? 0 : cancellable.cancelled.connect (
            () => Idle.add (() => {
                dialog.response (Gtk.ResponseType.DELETE_EVENT);
                return Source.REMOVE;
            })
        );
        shown (dialog);
        yield;
        dialog.disconnect (closed);
        if (cancelled != 0) {
            cancellable.disconnect (cancelled);
        }
    }

    // For tests, which answer it
    [DBus (visible = false)]
    public virtual void shown (Gtk.Dialog dialog) {
    }

    private Gtk.Dialog message (string parent_window, string title, string text) {
        var dialog = new Granite.MessageDialog.with_image_from_icon_name (
            title, text, "com.oculusdesktop.keyring.mauborgne", Gtk.ButtonsType.CLOSE
        );
        ((Gtk.Widget) dialog).realize ();
        var surface = dialog.get_surface () as Gdk.Wayland.Toplevel;
        if (surface != null && parent_window.has_prefix ("wayland:")) {
            surface.set_transient_for_exported (parent_window.substring (8));
        }
        dialog.response.connect (() => dialog.destroy ());
        dialog.present ();
        return dialog;
    }

    private async bool enable (string parent_window, Cancellable? cancellable) throws GLib.Error {
        // Software installs Mauborgne and has the person allow what it asks, if that is still to do
        var reply = yield bus.call (
            SOFTWARE, "/com/oculusdesktop/software", SOFTWARE, "InstallWithAccess",
            new Variant ("(ss)", Mauborgne.APP_ID, parent_window), new VariantType ("(s)"),
            DBusCallFlags.NONE, int.MAX, cancellable
        );
        if (reply.get_child_value (0).get_string () != "ready") {
            return false;
        }
        // Asked first, so that Mauborgne leaves offering Cloud Backup to this
        string status;
        try {
            status = yield mauborgne.cloud_status (cancellable);
        } catch (DBusError.UNKNOWN_METHOD e) {
            // One that was already installed is not updated by InstallWithAccess, and this one predates syncing
            tell_to_update (parent_window);
            return false;
        }
        if (status == "off") {
            status = yield mauborgne.set_up_cloud (cancellable);
        }
        if (status != "on") {
            return false;
        }
        // No standing access is asked for: Mauborgne asks the person about each passkey this service uses
        settings.set_boolean (SYNC, true);
        return true;
    }
}
