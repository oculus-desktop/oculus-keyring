// The preferences, against a stand-in for the sync service on the private bus

[DBus (name = "com.oculusdesktop.KeyringCloudSync1")]
public class FakeSync : Object {
    private bool on = false;
    public bool enabled { get { return on; } }
    [DBus (visible = false)]
    public bool fails = false;
    [DBus (visible = false)]
    public uint calls = 0;

    public bool set_enabled (bool enabled, string parent_window) throws Error {
        calls++;
        if (fails) {
            throw new DBusError.FAILED ("no");
        }
        on = enabled;
        return enabled;
    }
}

private void the_switch_follows_the_service () {
    try {
        var bus = Bus.get_sync (BusType.SESSION);
        var service = new FakeSync ();
        var id = bus.register_object ("/com/oculusdesktop/KeyringCloudSync", service);
        bus.call_sync (
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
            new Variant ("(su)", "com.oculusdesktop.KeyringCloudSync", (uint32) 4), null, DBusCallFlags.NONE, -1
        );

        var window = new Gtk.Window ();
        window.present ();
        var dialog = new Keyring.Preferences ();
        dialog.present (window);
        var rows = all (dialog, typeof (Adw.SwitchRow));
        assert_cmpuint (rows.length, EQ, 1);
        var row = (Adw.SwitchRow) rows[0];
        wait_for (() => row.sensitive);
        assert_false (row.active);

        row.active = true;
        wait_for (() => row.sensitive && service.calls == 1);
        assert_true (row.active);
        assert_cmpstr (row.subtitle, EQ, "On. New passkeys and saved passwords go to Mauborgne");

        service.fails = true;
        row.active = false;
        wait_for (() => row.sensitive && service.calls == 2);
        assert_cmpstr (row.subtitle, EQ, "Mauborgne could not be set up");

        window.destroy ();
        bus.unregister_object (id);
    } catch (Error e) {
        error ("%s", e.message);
    }
}

void add_preferences_tests () {
    Test.add_func ("/window/preferences", the_switch_follows_the_service);
}
