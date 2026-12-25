// The keyring window against a stand-in for the Secret Service on a private bus

const string SECRETS = "/org/freedesktop/secrets";

public struct FakeSecretValue {
    public ObjectPath session;
    public uint8[] parameters;
    public uint8[] value;
    public string content_type;
}

private void properties_changed (string path, string iface, string name, Variant value) {
    var changed = new VariantBuilder (new VariantType ("a{sv}"));
    changed.add ("{sv}", name, value);
    try {
        Bus.get_sync (BusType.SESSION).emit_signal (
            null, path, "org.freedesktop.DBus.Properties", "PropertiesChanged",
            new Variant ("(sa{sv}as)", iface, changed, null)
        );
    } catch (Error e) {
        error ("%s", e.message);
    }
}

[DBus (name = "org.freedesktop.Secret.Item")]
public class FakeItem : Object {
    public string label { owned get; construct; }
    public bool locked { get; default = false; }
    public uint64 created { get; default = 1; }
    public uint64 modified { get; default = 1; }
    public HashTable<string, string> attributes { owned get { return table; } }

    [DBus (visible = false)]
    public HashTable<string, string> table = new HashTable<string, string> (str_hash, str_equal);
    [DBus (visible = false)]
    public string secret = "";
    [DBus (visible = false)]
    public unowned FakeCollection collection;
    [DBus (visible = false)]
    public string path = "";

    public FakeItem (string label) {
        Object (label: label);
    }

    public void delete (out ObjectPath prompt) throws Error {
        collection.remove (this);
        prompt = new ObjectPath ("/");
    }

    public void get_secret (ObjectPath session, out FakeSecretValue value) throws Error {
        value = FakeSecretValue () {
            session = session, parameters = new uint8[0], value = secret.data, content_type = "text/plain"
        };
    }
}

[DBus (name = "org.freedesktop.Secret.Collection")]
public class FakeCollection : Object {
    public string label { owned get; construct; }
    public bool locked { get; set; default = false; }
    public uint64 created { get; default = 1; }
    public uint64 modified { get; default = 1; }
    public ObjectPath[] items {
        owned get {
            ObjectPath[] paths = {};
            foreach (var item in list.data) {
                paths += new ObjectPath (item.path);
            }
            return paths;
        }
    }

    [DBus (visible = false)]
    public GenericArray<FakeItem> list = new GenericArray<FakeItem> ();
    [DBus (visible = false)]
    public string path = "";
    [DBus (visible = false)]
    public uint deleted = 0;
    private uint next = 0;

    public FakeCollection (string name, string label) {
        Object (label: label);
        path = SECRETS + "/collection/" + name;
    }

    [DBus (visible = false)]
    public FakeItem add (DBusConnection bus, string label, string secret, string[] attributes) throws IOError {
        var item = new FakeItem (label);
        item.secret = secret;
        item.collection = this;
        for (int i = 0; i + 1 < attributes.length; i += 2) {
            item.table.insert (attributes[i], attributes[i + 1]);
        }
        item.path = "%s/i%u".printf (path, next++);
        bus.register_object (item.path, item);
        list.add (item);
        return item;
    }

    [DBus (visible = false)]
    public void remove (FakeItem gone) {
        list.remove (gone);
        deleted++;
        properties_changed (path, "org.freedesktop.Secret.Collection", "Items", items);
    }

    [DBus (visible = false)]
    public void set_lock (bool value) {
        locked = value;
        properties_changed (path, "org.freedesktop.Secret.Collection", "Locked", value);
    }
}

[DBus (name = "org.freedesktop.Secret.Service")]
public class FakeService : Object {
    public ObjectPath[] collections {
        owned get {
            ObjectPath[] paths = {};
            foreach (var collection in list.data) {
                paths += new ObjectPath (collection.path);
            }
            return paths;
        }
    }

    [DBus (visible = false)]
    public GenericArray<FakeCollection> list = new GenericArray<FakeCollection> ();

    public void open_session (string algorithm, Variant input, out Variant output, out ObjectPath result) throws Error {
        if (algorithm != "plain") {
            throw new DBusError.NOT_SUPPORTED ("Only plain sessions");
        }
        output = new Variant.string ("");
        result = new ObjectPath (SECRETS + "/session/s0");
    }

    public void unlock (ObjectPath[] objects, out ObjectPath[] unlocked, out ObjectPath prompt) throws Error {
        set_locks (objects, false);
        unlocked = objects;
        prompt = new ObjectPath ("/");
    }

    public void @lock (ObjectPath[] objects, out ObjectPath[] locked, out ObjectPath prompt) throws Error {
        set_locks (objects, true);
        locked = objects;
        prompt = new ObjectPath ("/");
    }

    private void set_locks (ObjectPath[] objects, bool locked) {
        foreach (var path in objects) {
            foreach (var collection in list.data) {
                if (collection.path == path) {
                    collection.set_lock (locked);
                }
            }
        }
    }
}

[DBus (name = "org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface")]
public class FakePasswords : Object {
    [DBus (visible = false)]
    public string changed = "";
    [DBus (visible = false)]
    public bool refuse = false;

    public void change_with_prompt (ObjectPath collection, out ObjectPath prompt) throws Error {
        if (refuse) {
            throw new IOError.PERMISSION_DENIED ("Locked");
        }
        changed = collection;
        prompt = new ObjectPath (SECRETS + "/prompt/p0");
    }
}

[DBus (name = "org.freedesktop.Secret.Prompt")]
public class FakePrompt : Object {
    [DBus (visible = false)]
    public uint shown = 0;

    public void prompt (string window_id) throws Error {
        shown++;
    }
}

private FakeService service;
private FakeCollection login;
private FakeCollection work;
private FakePasswords passwords;
private FakePrompt password_prompt;
private Gtk.Application app;

private void start_service () throws Error {
    var bus = Bus.get_sync (BusType.SESSION);
    service = new FakeService ();
    passwords = new FakePasswords ();
    password_prompt = new FakePrompt ();
    bus.register_object (SECRETS, service);
    bus.register_object (SECRETS, passwords);
    bus.register_object (SECRETS + "/prompt/p0", password_prompt);

    var session = new FakeCollection ("session", "Session");
    work = new FakeCollection ("work", "Work");
    login = new FakeCollection ("login", "login");
    foreach (var collection in new FakeCollection[] { session, work, login }) {
        bus.register_object (collection.path, collection);
        service.list.add (collection);
    }
    login.add (bus, "Wifi at home", "hunter2", { "xdg:schema", "x", "server", "router.example" });
    login.add (bus, "Email", "s3cret", { "username", "sam", "host", "mail.example", "xdg:schema", "y" });
    work.add (bus, "Build server", "pw", { "user", "ci" });
    // Every item has a detail: Granite.ListItem raises a critical when handed an empty description
    work.add (bus, "Chat", "pw2", { "user", "ci" });

    var reply = bus.call_sync (
        "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
        new Variant ("(su)", "org.freedesktop.secrets", (uint32) 4), null, DBusCallFlags.NONE, -1
    );
    uint32 code;
    reply.get ("(u)", out code);
    assert_cmpuint (code, EQ, 1);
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

private void reset_items () {
    try {
        var bus = Bus.get_sync (BusType.SESSION);
        if (login.list.length < 2) {
            login.add (bus, "Wifi at home", "hunter2", { "server", "router.example" });
            properties_changed (login.path, "org.freedesktop.Secret.Collection", "Items", login.items);
        }
    } catch (Error e) {
        error ("%s", e.message);
    }
    login.set_lock (false);
    work.set_lock (false);
}

private void close_window (Keyring.MainWindow window) {
    window.destroy ();
    while (MainContext.default ().iteration (false)) {
    }
}

private void lists_keyrings_and_sorts_passwords () {
    var window = open_window ();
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
    close_window (window);
}

private void security_chip_keyring_cannot_be_locked () {
    var dir = Path.build_filename (Environment.get_user_config_dir (), "credstore.encrypted");
    var credential = Path.build_filename (dir, "oo7.keyring-encryption-password");
    DirUtils.create_with_parents (dir, 0700);
    try {
        FileUtils.set_contents (credential, "x");
    } catch (FileError e) {
        error ("%s", e.message);
    }
    var window = open_window ();
    var row = (Keyring.CollectionRow) list_of (window, typeof (Keyring.CollectionRow)).get_selected_row ();
    assert_true (row.uses_chip);
    assert_false (button_with_icon (window, "changes-").visible);
    close_window (window);
    FileUtils.unlink (credential);
}

private void search_filters_passwords () {
    var window = open_window ();
    var entry = (Gtk.SearchEntry) all (window, typeof (Gtk.SearchEntry))[0];
    var row = (Keyring.ItemRow) all (window, typeof (Keyring.ItemRow))[0];
    assert_true (row.matches ("MAIL.example"));
    assert_false (row.matches ("router"));

    entry.text = "nothing like this";
    wait_for (() => stack_of (window).visible_child_name == "no-results");
    entry.text = "wifi";
    wait_for (() => stack_of (window).visible_child_name == "items");
    close_window (window);
}

private void locking_and_unlocking () {
    var window = open_window ();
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
    close_window (window);
}

private void delete_can_be_undone () {
    var window = open_window ();
    var row = (Keyring.ItemRow) all (window, typeof (Keyring.ItemRow))[0];
    var deleted = login.deleted;
    button_with_icon (row, "edit-delete").clicked ();
    wait_for (() => !row.get_child_visible ());

    ((ActionGroup) window).activate_action ("undo", null);
    wait_for (() => row.get_child_visible ());
    assert_cmpuint (login.deleted, EQ, deleted);
    close_window (window);
}

private void closing_removes_what_was_deleted () {
    var window = open_window ();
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
    reset_items ();
}

private void other_keyring_password_can_be_changed () {
    var window = open_window ();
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
    passwords.refuse = false;
    close_window (window);
}

private void details_dialog_shows_the_secret () {
    var window = open_window ();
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
    close_window (window);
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
        start_service ();
        app = new Gtk.Application ("com.oculusdesktop.keyring.test", ApplicationFlags.NON_UNIQUE);
        app.register ();
    } catch (Error e) {
        error ("%s", e.message);
    }

    Test.add_func ("/window/lists", lists_keyrings_and_sorts_passwords);
    Test.add_func ("/window/security-chip", security_chip_keyring_cannot_be_locked);
    Test.add_func ("/window/search", search_filters_passwords);
    Test.add_func ("/window/lock", locking_and_unlocking);
    Test.add_func ("/window/undo", delete_can_be_undone);
    Test.add_func ("/window/close-deletes", closing_removes_what_was_deleted);
    Test.add_func ("/window/change-password", other_keyring_password_can_be_changed);
    Test.add_func ("/dialog/secret", details_dialog_shows_the_secret);
    var result = Test.run ();
    test_bus.stop ();
    DirUtils.remove (Path.build_filename (config, "credstore.encrypted"));
    DirUtils.remove (config);
    return result;
}
