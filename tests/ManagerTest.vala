// The keyring window against a stand-in for the Secret Service on a private bus

private FakeService service;
private FakeCollection login;
private FakeCollection work;
private FakePasswords passwords;
private FakePrompt password_prompt;
private Gtk.Application app;
private Keyring.MainWindow window;

// What a case's stand-in is exported as, apart from its items
private uint[] exported;

private void claim_name () throws Error {
    var reply = Bus.get_sync (BusType.SESSION).call_sync (
        "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
        new Variant ("(su)", "org.freedesktop.secrets", (uint32) 4), null, DBusCallFlags.NONE, -1
    );
    uint32 code;
    reply.get ("(u)", out code);
    assert_cmpuint (code, EQ, 1);
}

// A stand-in of the case's own, with the keyrings and passwords as they were at first
private void set_up_service (void* fixture) {
    try {
        var bus = Bus.get_sync (BusType.SESSION);
        service = new FakeService ();
        passwords = new FakePasswords ();
        password_prompt = new FakePrompt ();
        exported = {};
        exported += bus.register_object (SECRETS, service);
        exported += bus.register_object (SECRETS, passwords);
        exported += bus.register_object (SECRETS + "/prompt/p0", password_prompt);

        var session = new FakeCollection ("session", "Session");
        work = new FakeCollection ("work", "Work");
        login = new FakeCollection ("login", "login");
        foreach (var collection in new FakeCollection[] { session, work, login }) {
            exported += bus.register_object (collection.path, collection);
            service.list.add (collection);
        }
        login.add (bus, "Wifi at home", "hunter2", { "xdg:schema", "x", "server", "router.example" });
        login.add (bus, "Email", "s3cret", { "username", "sam", "host", "mail.example", "xdg:schema", "y" });
        work.add (bus, "Build server", "pw", { "user", "ci" });
        // Every item has a detail: Granite.ListItem raises a critical when handed an empty description
        work.add (bus, "Chat", "pw2", { "user", "ci" });
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private void set_up (void* fixture) {
    set_up_service (fixture);
    window = open_window ();
}

private void drain () {
    while (MainContext.default ().iteration (false)) {
    }
}

private void tear_down (void* fixture) {
    var toplevels = Gtk.Window.list_toplevels ();
    foreach (unowned var toplevel in toplevels) {
        ((Gtk.Window) toplevel).destroy ();
    }
    window = null;
    drain ();

    try {
        var bus = Bus.get_sync (BusType.SESSION);
        foreach (var collection in service.list.data) {
            collection.unexport_items (bus);
        }
        foreach (var id in exported) {
            bus.unregister_object (id);
        }
    } catch (IOError e) {
        error ("%s", e.message);
    }
    // libsecret keeps what it has seen; the next case starts afresh
    Secret.Service.disconnect ();
    drain ();
    FileUtils.unlink (chip_credential ());
}

private string chip_credential () {
    return Path.build_filename (
        Environment.get_user_config_dir (), "credstore.encrypted", "oo7.keyring-encryption-password"
    );
}

private Gtk.ListBox list_of (Gtk.Widget window, Type row_type) {
    var lists = all (window, typeof (Gtk.ListBox));
    for (int i = 0; i < lists.length; i++) {
        var list = (Gtk.ListBox) lists[i];
        var first = list.get_row_at_index (0);
        if (first != null && first.get_type () == row_type) {
            return list;
        }
    }
    assert_not_reached ();
}

private string[] item_labels (Gtk.Widget window) {
    string[] labels = {};
    var rows = all (window, typeof (Keyring.ItemRow));
    for (int i = 0; i < rows.length; i++) {
        labels += ((Keyring.ItemRow) rows[i]).item.get_label ();
    }
    return labels;
}

private Gtk.Stack stack_of (Gtk.Widget window) {
    var stacks = all (window, typeof (Gtk.Stack));
    for (int i = 0; i < stacks.length; i++) {
        var stack = (Gtk.Stack) stacks[i];
        if (stack.get_child_by_name ("no-results") != null) {
            return stack;
        }
    }
    assert_not_reached ();
}

private Gtk.Button button_with_icon (Gtk.Widget root, string prefix) {
    var buttons = all (root, typeof (Gtk.Button));
    for (int i = 0; i < buttons.length; i++) {
        var button = (Gtk.Button) buttons[i];
        if (button.icon_name != null && button.icon_name.has_prefix (prefix)) {
            return button;
        }
    }
    assert_not_reached ();
}

// A window on a fresh service, once the login keyring is listed
private Keyring.MainWindow open_window () {
    var window = new Keyring.MainWindow (app);
    window.present ();
    wait_for (() => item_labels (window).length == 2 && stack_of (window).visible_child_name == "items");
    return window;
}

private void lists_keyrings_and_sorts_passwords () {
    var keyrings = list_of (window, typeof (Keyring.CollectionRow));
    // The session keyring is left out, and the login keyring is picked though it is not first
    assert_null (keyrings.get_row_at_index (2));
    var selected = (Keyring.CollectionRow) keyrings.get_selected_row ();
    assert_true (selected.is_login);
    assert_cmpstr (selected.label, EQ, "Login");
    assert_cmpstr (window.title, EQ, "Login");
    assert_cmpstr (string.joinv (",", item_labels (window)), EQ, "Email,Wifi at home");
    assert_true (has_text (window, "sam · mail.example"));
    // The login keyring's password follows the login password
    assert_false (button_with_icon (window, "dialog-password").visible);
}

private void security_chip_keyring_cannot_be_locked () {
    var credential = chip_credential ();
    DirUtils.create_with_parents (Path.get_dirname (credential), 0700);
    try {
        FileUtils.set_contents (credential, "x");
    } catch (FileError e) {
        error ("%s", e.message);
    }
    window = open_window ();
    var row = (Keyring.CollectionRow) list_of (window, typeof (Keyring.CollectionRow)).get_selected_row ();
    assert_true (row.uses_chip);
    assert_false (button_with_icon (window, "changes-").visible);
}

private void search_filters_passwords () {
    var entry = (Gtk.SearchEntry) all (window, typeof (Gtk.SearchEntry))[0];
    var row = (Keyring.ItemRow) all (window, typeof (Keyring.ItemRow))[0];
    assert_true (row.matches ("MAIL.example"));
    assert_false (row.matches ("router"));

    entry.text = "nothing like this";
    wait_for (() => stack_of (window).visible_child_name == "no-results");
    entry.text = "wifi";
    wait_for (() => stack_of (window).visible_child_name == "items");
}

private void locking_and_unlocking () {
    var button = button_with_icon (window, "changes-");
    button.clicked ();
    wait_for (() => stack_of (window).visible_child_name == "locked");
    assert_true (login.locked);
    assert_cmpuint (item_labels (window).length, EQ, 0);
    assert_false (((Gtk.SearchEntry) all (window, typeof (Gtk.SearchEntry))[0]).sensitive);

    button.clicked ();
    wait_for (() => stack_of (window).visible_child_name == "items");
    assert_false (login.locked);
    assert_cmpuint (item_labels (window).length, EQ, 2);
}

private void delete_can_be_undone () {
    var row = (Keyring.ItemRow) all (window, typeof (Keyring.ItemRow))[0];
    var deleted = login.deleted;
    button_with_icon (row, "edit-delete").clicked ();
    wait_for (() => !row.get_child_visible ());

    ((ActionGroup) window).activate_action ("undo", null);
    wait_for (() => row.get_child_visible ());
    assert_cmpuint (login.deleted, EQ, deleted);
}

private void closing_removes_what_was_deleted () {
    var row = (Keyring.ItemRow) all (window, typeof (Keyring.ItemRow))[1];
    assert_cmpstr (row.item.get_label (), EQ, "Wifi at home");
    var deleted = login.deleted;
    button_with_icon (row, "edit-delete").clicked ();
    wait_for (() => !row.get_child_visible ());
    // Not removed until the Undo offer goes away
    assert_cmpuint (login.deleted, EQ, deleted);

    window.close ();
    wait_for (() => login.deleted == deleted + 1);
    assert_cmpuint (login.list.length, EQ, 1);
}

private void other_keyring_password_can_be_changed () {
    var keyrings = list_of (window, typeof (Keyring.CollectionRow));
    // libsecret lists keyrings in no particular order
    var other = (Keyring.CollectionRow) keyrings.get_row_at_index (0);
    if (other.is_login) {
        other = (Keyring.CollectionRow) keyrings.get_row_at_index (1);
    }
    keyrings.select_row (other);
    wait_for (() => window.title == "Work" && item_labels (window).length == 2);

    var button = button_with_icon (window, "dialog-password");
    assert_true (button.visible);
    var shown = password_prompt.shown;
    button.clicked ();
    wait_for (() => password_prompt.shown == shown + 1);
    assert_cmpstr (passwords.changed, EQ, work.path);

    // A refusal is told to the person
    passwords.refuse = true;
    var windows = app.get_windows ().length ();
    button.clicked ();
    wait_for (() => app.get_windows ().length () > windows || Gtk.Window.list_toplevels ().length () > windows);
    var found = false;
    foreach (var toplevel in Gtk.Window.list_toplevels ()) {
        if (toplevel is Granite.MessageDialog && has_text (toplevel, "Couldn’t change the keyring password")) {
            found = true;
            ((Gtk.Window) toplevel).destroy ();
        }
    }
    assert_true (found);
}

private void details_dialog_shows_the_secret () {
    var rows = all (window, typeof (Keyring.ItemRow));
    var email = (Keyring.ItemRow) rows[0];
    var dialog = new Keyring.ItemDialog (email.item);
    var entry = (Gtk.PasswordEntry) all (dialog, typeof (Gtk.PasswordEntry))[0];
    wait_for (() => entry.text == "s3cret");
    assert_true (has_text (dialog, "Username"));
    assert_true (has_text (dialog, "sam"));
    assert_false (has_text (dialog, "Xdg:schema"));

    int asked = 0;
    dialog.delete_requested.connect (() => asked++);
    dialog.response (Gtk.ResponseType.REJECT);
    assert_cmpint (asked, EQ, 1);
}

// Each case has its own Secret Service now, so the list being filled again needs a case of its own
private void a_new_keyring_is_listed () {
    try {
        var added = new FakeCollection ("family", "Family");
        exported += Bus.get_sync (BusType.SESSION).register_object (added.path, added);
        service.list.add (added);
        properties_changed (SECRETS, "org.freedesktop.Secret.Service", "Collections", service.collections);
    } catch (Error e) {
        error ("%s", e.message);
    }
    wait_for (() => list_of (window, typeof (Keyring.CollectionRow)).get_row_at_index (2) != null);
}

private void passkeys_are_not_shown_as_passwords () {
    try {
        login.add (
            Bus.get_sync (BusType.SESSION), "Passkey for example.com (sam)", "{}",
            { "xdg:schema", Passkeys.Passkey.SCHEMA, "rp-id", "example.com", "user-name", "sam",
              "user-display-name", "Sam Jones", "created", "1800000000" }
        );
        properties_changed (login.path, "org.freedesktop.Secret.Collection", "Items", login.items);
    } catch (Error e) {
        error ("%s", e.message);
    }
    window = new Keyring.MainWindow (app);
    window.present ();
    wait_for (() => item_labels (window).length == 3);
    assert_true (has_text (window, "example.com"));
    assert_true (has_text (window, "Passkey · sam"));

    Keyring.ItemRow? row = null;
    var rows = all (window, typeof (Keyring.ItemRow));
    for (int i = 0; i < rows.length; i++) {
        var each = (Keyring.ItemRow) rows[i];
        if (Keyring.ItemRow.passkey_of (each.item) != null) {
            row = each;
        }
    }
    var dialog = new Keyring.ItemDialog (row.item);
    // Nothing to reveal or copy
    assert_cmpuint (all (dialog, typeof (Gtk.PasswordEntry)).length, EQ, 0);
    assert_true (has_text (dialog, "Sam Jones"));
    assert_true (has_text (dialog, "sam"));
    dialog.destroy ();
}

public static int main (string[] args) {
    // A config folder of this run's own, set before GLib first looks for it
    string config;
    try {
        config = DirUtils.make_tmp ("keyring-config-XXXXXX");
    } catch (FileError e) {
        error ("%s", e.message);
    }
    Environment.set_variable ("XDG_CONFIG_HOME", config, true);
    if (!start_display_and_bus ()) {
        return 77;
    }
    Test.init (ref args);
    Log.set_always_fatal (LogLevelFlags.LEVEL_ERROR | LogLevelFlags.LEVEL_CRITICAL);
    Granite.init ();
    try {
        claim_name ();
        app = new Gtk.Application ("com.oculusdesktop.keyring.test", ApplicationFlags.NON_UNIQUE);
        app.register ();
    } catch (Error e) {
        error ("%s", e.message);
    }

    var windows = new TestSuite ("window");
    windows.add (new TestCase ("lists", set_up, (fixture) => lists_keyrings_and_sorts_passwords (), tear_down));
    windows.add (new TestCase ("security-chip", set_up_service,
        (fixture) => security_chip_keyring_cannot_be_locked (), tear_down));
    windows.add (new TestCase ("search", set_up, (fixture) => search_filters_passwords (), tear_down));
    windows.add (new TestCase ("lock", set_up, (fixture) => locking_and_unlocking (), tear_down));
    windows.add (new TestCase ("undo", set_up, (fixture) => delete_can_be_undone (), tear_down));
    windows.add (new TestCase ("close-deletes", set_up, (fixture) => closing_removes_what_was_deleted (), tear_down));
    windows.add (new TestCase ("change-password", set_up,
        (fixture) => other_keyring_password_can_be_changed (), tear_down));
    windows.add (new TestCase ("keyring-appears", set_up, (fixture) => a_new_keyring_is_listed (), tear_down));
    windows.add (new TestCase ("passkeys", set_up_service,
        (fixture) => passkeys_are_not_shown_as_passwords (), tear_down));
    TestSuite.get_root ().add_suite ((owned) windows);
    var dialogs = new TestSuite ("dialog");
    dialogs.add (new TestCase ("secret", set_up, (fixture) => details_dialog_shows_the_secret (), tear_down));
    TestSuite.get_root ().add_suite ((owned) dialogs);
    add_preferences_tests ();
    var result = Test.run ();
    test_bus.stop ();
    DirUtils.remove (Path.build_filename (config, "credstore.encrypted"));
    DirUtils.remove (config);
    return result;
}
