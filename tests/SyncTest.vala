// Syncing with Mauborgne: against stand-ins for Mauborgne and Software on the private bus

private const string NAME = "io.github.jhaygood86.mauborgne.Credentials";
private const string PATH = "/io/github/jhaygood86/mauborgne/Credentials";

public struct FakePasskey {
    public string credential_id;
    public string rp_id;
    public string username;
}

[DBus (name = "io.github.jhaygood86.mauborgne.Credentials1.Error")]
public errordomain FakeRefusal {
    EXISTS,
    DENIED,
    NOT_SUPPORTED
}

[DBus (name = "io.github.jhaygood86.mauborgne.Credentials1")]
public class FakeMauborgne : Object {
    [DBus (visible = false)]
    public GenericArray<string> calls = new GenericArray<string> ();
    [DBus (visible = false)]
    public string status = "off";
    [DBus (visible = false)]
    public string after_setup = "on";
    [DBus (visible = false)]
    public bool listing_fails = false;
    [DBus (visible = false)]
    public bool outdated = false;
    [DBus (visible = false)]
    public bool refuses_status = false;
    [DBus (visible = false)]
    public FakePasskey[] passkeys = {};
    [DBus (visible = false)]
    public string last_request = "";
    [DBus (visible = false)]
    public string listed_for = "";
    // The error that making a passkey fails with
    [DBus (visible = false)]
    public FakeRefusal? refusal = null;

    public string get_cloud_backup_status () throws Error {
        calls.add ("status");
        if (refuses_status) {
            throw new DBusError.FAILED ("Allow Mauborgne to identify other apps");
        }
        if (outdated) {
            throw new DBusError.UNKNOWN_METHOD ("No such method");
        }
        return status;
    }

    public string set_up_cloud_backup () throws Error {
        calls.add ("setup");
        status = after_setup;
        return status;
    }

    public FakePasskey[] list_passkeys (string origin) throws Error {
        calls.add ("list");
        listed_for = origin;
        if (listing_fails) {
            throw new DBusError.FAILED ("Busy");
        }
        return passkeys;
    }

    public string get_assertion (string origin, string request_json, uint8[] client_data_hash) throws Error {
        calls.add ("use");
        last_request = request_json;
        return "{\"id\":\"synced\"}";
    }

    public string create_credential (string origin, string request_json, uint8[] client_data_hash) throws Error {
        calls.add ("create");
        if (refusal != null) {
            throw refusal;
        }
        return "{\"id\":\"made\"}";
    }
}

[DBus (name = "com.oculusdesktop.software")]
public class FakeSoftware : Object {
    [DBus (visible = false)]
    public GenericArray<string> calls = new GenericArray<string> ();
    [DBus (visible = false)]
    public string result = "ready";

    public string install_with_access (string app_id, string parent_window) throws Error {
        calls.add (app_id + " " + parent_window);
        return result;
    }
}

private class ScriptedSync : Passkeys.CloudSync {
    public int reply = Gtk.ResponseType.ACCEPT;
    public uint offers = 0;
    public uint updates = 0;

    public ScriptedSync (DBusConnection connection, Settings settings) {
        base (connection, settings);
    }

    public override void tell_to_update (string parent_window) {
        updates++;
        base.tell_to_update (parent_window);
    }

    public uint failures = 0;
    // Given up on while the failure is being read
    public Cancellable? give_up = null;

    public override void shown (Gtk.Dialog dialog) {
        failures++;
        Idle.add (() => {
            if (give_up != null) {
                give_up.cancel ();
            } else {
                dialog.response (Gtk.ResponseType.CLOSE);
            }
            return Source.REMOVE;
        });
    }

    public override Passkeys.OfferDialog create_dialog (string parent_window) throws Error {
        var dialog = base.create_dialog (parent_window);
        assert_cmpstr (dialog.secondary_label.get_text (), EQ,
                       "Mauborgne Cloud Backup & Sync keeps your passkeys and saved passwords with you:");
        offers++;
        Idle.add (() => {
            dialog.response (reply);
            return Source.REMOVE;
        });
        return dialog;
    }
}

private string joined (GenericArray<string> calls) {
    var all = "";
    foreach (unowned var call in calls.data) {
        all += (all == "" ? "" : ";") + call;
    }
    return all;
}

private FakeMauborgne mauborgne;
private FakeSoftware software;
private Settings settings;
private uint[] registered;

private void fake_services () {
    mauborgne = new FakeMauborgne ();
    software = new FakeSoftware ();
    settings = new Settings ("com.oculusdesktop.keyring");
    settings.reset ("mauborgne-sync");
    settings.reset ("mauborgne-offer-skipped");
    try {
        registered += portal.register_object (PATH, mauborgne);
        registered += portal.register_object ("/com/oculusdesktop/software", software);
    } catch (IOError e) {
        error ("%s", e.message);
    }
}

private void remove_services () {
    foreach (var id in registered) {
        portal.unregister_object (id);
    }
    registered = {};
}

private bool considered (Passkeys.CloudSync sync) {
    var result = finish ((done) => sync.consider.begin ("wayland:handle", null, done));
    try {
        return sync.consider.end (result);
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private void enabling_installs_and_sets_up () {
    var sync = new ScriptedSync (bus, settings);
    assert_true (considered (sync));
    assert_true (sync.enabled);
    assert_cmpstr (software.calls[0], EQ, "io.github.jhaygood86.mauborgne wayland:handle");
    // The status is asked first, so that Mauborgne leaves the offer to this
    assert_cmpstr (joined (mauborgne.calls), EQ, "status;setup");
    assert_true (considered (sync));
    assert_cmpuint (sync.offers, EQ, 1);
}

private void skipping_is_remembered () {
    var sync = new ScriptedSync (bus, settings);
    sync.reply = Gtk.ResponseType.REJECT;
    assert_false (considered (sync));
    assert_true (settings.get_boolean ("mauborgne-offer-skipped"));
    assert_false (considered (new ScriptedSync (bus, settings)));
    assert_cmpuint (software.calls.length, EQ, 0);
}

// Why it is not on is said before the passkey choices come up
private void a_failure_is_told () {
    mauborgne.refuses_status = true;
    var sync = new ScriptedSync (bus, settings);
    Test.expect_message (null, LogLevelFlags.LEVEL_WARNING, "*Could not turn on syncing*");
    assert_false (considered (sync));
    Test.assert_expected_messages ();
    assert_cmpuint (sync.failures, EQ, 1);
    assert_false (sync.enabled);

    var left = new ScriptedSync (bus, settings);
    left.give_up = new Cancellable ();
    Test.expect_message (null, LogLevelFlags.LEVEL_WARNING, "*Could not turn on syncing*");
    var result = finish ((done) => left.consider.begin ("wayland:handle", left.give_up, done));
    try {
        left.consider.end (result);
        assert_not_reached ();
    } catch (Error e) {
        assert_true (e is IOError.CANCELLED);
    }
    Test.assert_expected_messages ();
    assert_cmpuint (left.failures, EQ, 1);
}

private void closing_asks_again_next_login () {
    var sync = new ScriptedSync (bus, settings);
    sync.reply = Gtk.ResponseType.DELETE_EVENT;
    assert_false (considered (sync));
    assert_false (considered (sync));
    assert_cmpuint (sync.offers, EQ, 1);
    assert_false (settings.get_boolean ("mauborgne-offer-skipped"));
}

private void an_unfinished_setup_leaves_it_off () {
    software.result = "cancelled";
    assert_false (considered (new ScriptedSync (bus, settings)));
    assert_cmpuint (mauborgne.calls.length, EQ, 0);

    software.result = "ready";
    mauborgne.after_setup = "off";
    assert_false (considered (new ScriptedSync (bus, settings)));
    assert_false (settings.get_boolean ("mauborgne-sync"));

    // A Mauborgne from before syncing: the person is told to update it
    mauborgne.outdated = true;
    var old = new ScriptedSync (bus, settings);
    assert_false (considered (old));
    assert_cmpuint (old.updates, EQ, 1);
    assert_false (settings.get_boolean ("mauborgne-sync"));
}

private void synced_passkeys_are_offered_first () {
    settings.set_boolean ("mauborgne-sync", true);
    var one = flow ();
    one.sync = new ScriptedSync (bus, settings);
    one.mauborgne = new Passkeys.Mauborgne (bus);
    var made = new Asked ().register (one, creation_options (), "wayland:handle");
    shows (one, "Mauborgne");
    assert_true (has_text (one.dialog, "Most secure; stays only here"));
    pick (one, 0);
    made.succeeds ();
    assert_cmpstr (made.response, EQ, "{\"id\":\"made\"}");
    assert_cmpuint (login.list.length, EQ, 0);

    mauborgne.passkeys = { FakePasskey () { credential_id = "c3luY2Vk", rp_id = "example.com", username = "sam" } };
    var two = flow ();
    two.sync = one.sync;
    two.mauborgne = one.mauborgne;
    // From a page below the site: Mauborgne is asked for the site the passkeys belong to
    var used = new Asked ().sign_in (two, request_options (), "https://app.example.com");
    shows (two, "sam, in Mauborgne");
    pick (two, 0);
    used.succeeds ();
    assert_cmpstr (used.response, EQ, "{\"id\":\"synced\"}");
    assert_cmpstr (mauborgne.listed_for, EQ, "https://example.com");
    assert_true (mauborgne.last_request.contains ("c3luY2Vk"));
}

private void a_refusal_is_named_for_the_page () {
    settings.set_boolean ("mauborgne-sync", true);
    FakeRefusal[] refusals = { new FakeRefusal.EXISTS ("no"), new FakeRefusal.DENIED ("no"),
                               new FakeRefusal.NOT_SUPPORTED ("no") };
    string[] names = { "InvalidStateError", "NotAllowedError", "NotSupportedError" };
    for (int i = 0; i < refusals.length; i++) {
        mauborgne.refusal = refusals[i];
        var one = flow ();
        one.sync = new ScriptedSync (bus, settings);
        one.mauborgne = new Passkeys.Mauborgne (bus);
        var made = new Asked ().register (one, creation_options (), "wayland:handle");
        shows (one, "Mauborgne");
        pick (one, 0);
        made.fails (names[i]);
    }
}

private void mauborgne_failing_leaves_the_rest () {
    settings.set_boolean ("mauborgne-sync", true);
    mauborgne.listing_fails = true;
    var one = flow ();
    one.sync = new ScriptedSync (bus, settings);
    one.mauborgne = new Passkeys.Mauborgne (bus);
    var used = new Asked ().sign_in (one, request_options ());
    wait_for (() => one.dialog != null && one.dialog.visible && all (one.dialog, typeof (Gtk.ListBox)).length == 1);
    assert_false (has_text (one.dialog, "sam, in Mauborgne"));
    one.dialog.dismissed ();
    used.fails ("NotAllowedError");
}

private void the_switch_is_on_the_bus () {
    var sync = new ScriptedSync (bus, settings);
    var proc = "";
    try {
        proc = DirUtils.make_tmp ("sync-XXXXXX");
        var id = bus.register_object (Passkeys.CloudSync.OBJECT_PATH, (Passkeys.CloudSync) sync);
        var set = finish ((done) => portal.call.begin (
            bus.unique_name, Passkeys.CloudSync.OBJECT_PATH, "com.oculusdesktop.KeyringCloudSync1", "SetEnabled",
            new Variant ("(bs)", true, ""), new VariantType ("(b)"), DBusCallFlags.NONE, -1, null, done
        ));
        assert_true (portal.call.end (set).get_child_value (0).get_boolean ());

        // Another app in a sandbox may not; Oculus Web may
        sync.proc = proc;
        var info = Path.build_filename (proc, "%d".printf (Posix.getpid ()), "root", ".flatpak-info");
        DirUtils.create_with_parents (Path.get_dirname (info), 0700);
        FileUtils.set_contents (info, "[Application]\nname=org.example.Other\n");
        var refused = finish ((done) => portal.call.begin (
            bus.unique_name, Passkeys.CloudSync.OBJECT_PATH, "com.oculusdesktop.KeyringCloudSync1", "SetEnabled",
            new Variant ("(bs)", false, ""), new VariantType ("(b)"), DBusCallFlags.NONE, -1, null, done
        ));
        try {
            portal.call.end (refused);
            assert_not_reached ();
        } catch (Error e) {
            assert_true (e is DBusError.ACCESS_DENIED);
        }
        assert_true (sync.enabled);

        FileUtils.set_contents (info, "[Application]\nname=com.oculusdesktop.web\n");
        var off = finish ((done) => portal.call.begin (
            bus.unique_name, Passkeys.CloudSync.OBJECT_PATH, "com.oculusdesktop.KeyringCloudSync1", "SetEnabled",
            new Variant ("(bs)", false, ""), new VariantType ("(b)"), DBusCallFlags.NONE, -1, null, done
        ));
        assert_false (portal.call.end (off).get_child_value (0).get_boolean ());
        assert_false (sync.enabled);
        bus.unregister_object (id);
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private void sync_up (void* fixture) {
    forget_all ();
    fake_services ();
}

private void sync_down (void* fixture) {
    remove_services ();
    tear_down (fixture);
}

void add_sync_tests (TestSuite passkeys) {
    try {
        foreach (unowned var name in new string[] { NAME, "com.oculusdesktop.software" }) {
            portal.call_sync (
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                new Variant ("(su)", name, (uint32) 4), null, DBusCallFlags.NONE, -1
            );
        }
    } catch (Error e) {
        error ("%s", e.message);
    }
    var suite = new TestSuite ("sync");
    suite.add (new TestCase ("enable", sync_up, (fixture) => enabling_installs_and_sets_up (), sync_down));
    suite.add (new TestCase ("skip", sync_up, (fixture) => skipping_is_remembered (), sync_down));
    suite.add (new TestCase ("failure", sync_up, (fixture) => a_failure_is_told (), sync_down));
    suite.add (new TestCase ("closed", sync_up, (fixture) => closing_asks_again_next_login (), sync_down));
    suite.add (new TestCase ("unfinished", sync_up, (fixture) => an_unfinished_setup_leaves_it_off (), sync_down));
    suite.add (new TestCase ("passkeys", sync_up, (fixture) => synced_passkeys_are_offered_first (), sync_down));
    suite.add (new TestCase ("refusals", sync_up, (fixture) => a_refusal_is_named_for_the_page (), sync_down));
    suite.add (new TestCase ("failing", sync_up, (fixture) => mauborgne_failing_leaves_the_rest (), sync_down));
    suite.add (new TestCase ("switch", sync_up, (fixture) => the_switch_is_on_the_bus (), sync_down));
    passkeys.add_suite ((owned) suite);
}
