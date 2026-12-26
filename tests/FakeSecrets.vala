// A stand-in for the Secret Service on a private bus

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

    [DBus (visible = false)]
    public bool matches (HashTable<string, string> wanted) {
        var found = true;
        wanted.foreach ((key, value) => found = found && table[key] == value);
        return found;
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
    // Every item ever exported, deleted ones too, for unregistering
    private uint[] exported = {};
    private uint next = 0;

    // What CreateItem gets: the label and attributes as the item's properties
    public void create_item (
        BusName sender, HashTable<string, Variant> properties, FakeSecretValue secret, bool replace,
        out ObjectPath item, out ObjectPath prompt
    ) throws Error {
        var label = properties["org.freedesktop.Secret.Item.Label"].get_string ();
        var created = add (
            Bus.get_sync (BusType.SESSION), label, "%.*s".printf (secret.value.length, (string) secret.value), {}
        );
        var attributes = properties["org.freedesktop.Secret.Item.Attributes"].iterator ();
        string key, value;
        while (attributes.next ("{ss}", out key, out value)) {
            created.table.insert (key, value);
        }
        properties_changed (path, "org.freedesktop.Secret.Collection", "Items", items);
        item = new ObjectPath (created.path);
        prompt = new ObjectPath ("/");
    }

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
        exported += bus.register_object (item.path, item);
        list.add (item);
        return item;
    }

    [DBus (visible = false)]
    public void unexport_items (DBusConnection bus) {
        foreach (var id in exported) {
            bus.unregister_object (id);
        }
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

    public void search_items (
        HashTable<string, string> attributes, out ObjectPath[] unlocked, out ObjectPath[] locked
    ) throws Error {
        ObjectPath[] open = {};
        ObjectPath[] shut = {};
        foreach (var collection in list.data) {
            foreach (var item in collection.list.data) {
                if (item.matches (attributes)) {
                    if (collection.locked) {
                        shut += new ObjectPath (item.path);
                    } else {
                        open += new ObjectPath (item.path);
                    }
                }
            }
        }
        unlocked = open;
        locked = shut;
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

