/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// A passkey held by Mauborgne
public class Passkeys.Synced : Object {
    public string credential_id { get; construct; }
    public string user_name { get; construct; }

    public Synced (string credential_id, string user_name) {
        Object (credential_id: credential_id, user_name: user_name);
    }
}

// Mauborgne's Credentials1. Any call may show a dialog, or set up Cloud Backup, so each may take minutes.
public class Passkeys.Mauborgne : Object {
    public const string APP_ID = "io.github.jhaygood86.mauborgne";
    private const string NAME = "io.github.jhaygood86.mauborgne.Credentials";
    private const string PATH = "/io/github/jhaygood86/mauborgne/Credentials";
    private const string INTERFACE = "io.github.jhaygood86.mauborgne.Credentials1";
    private const int TIMEOUT = 10 * 60 * 1000;

    private DBusConnection bus;

    public Mauborgne (DBusConnection bus) {
        this.bus = bus;
    }

    private async Variant call (string method, Variant? parameters, string reply, Cancellable? cancellable)
    throws GLib.Error {
        return yield bus.call (NAME, PATH, INTERFACE, method, parameters, new VariantType (reply),
                               DBusCallFlags.NONE, TIMEOUT, cancellable);
    }

    public async void request_access (string[] rights, Cancellable? cancellable) throws GLib.Error {
        var reply = yield call ("RequestAccess", new Variant.tuple ({ new Variant.strv (rights) }), "(as)", cancellable);
        var granted = reply.get_child_value (0).get_strv ();
        foreach (unowned var right in rights) {
            if (!(right in granted)) {
                throw new Passkeys.Error.NOT_ALLOWED ("Mauborgne did not allow %s".printf (right));
            }
        }
    }

    // "on", "off" or "unavailable"
    public async string cloud_status (Cancellable? cancellable) throws GLib.Error {
        var reply = yield call ("GetCloudBackupStatus", null, "(s)", cancellable);
        return reply.get_child_value (0).get_string ();
    }

    public async string set_up_cloud (Cancellable? cancellable) throws GLib.Error {
        var reply = yield call ("SetUpCloudBackup", null, "(s)", cancellable);
        return reply.get_child_value (0).get_string ();
    }

    public async GenericArray<Synced> list (string origin, Cancellable? cancellable) throws GLib.Error {
        var reply = yield call ("ListPasskeys", new Variant ("(s)", origin), "(a(sss))", cancellable);
        var found = new GenericArray<Synced> ();
        foreach (var entry in reply.get_child_value (0)) {
            found.add (new Synced (entry.get_child_value (0).get_string (), entry.get_child_value (2).get_string ()));
        }
        return found;
    }

    private async string ceremony (string method, string origin, string request, Cancellable? cancellable)
    throws GLib.Error {
        // Held here: handed straight over, Vala releases it a second time
        var no_hash = new Variant.from_bytes (new VariantType ("ay"), new Bytes ({}), true);
        var parameters = new Variant ("(ss@ay)", origin, request, no_hash);
        try {
            var reply = yield call (method, parameters, "(s)", cancellable);
            return reply.get_child_value (0).get_string ();
        } catch (GLib.Error e) {
            throw for_page (e);
        }
    }

    // What the page is told when Mauborgne refuses
    private static GLib.Error for_page (GLib.Error error) {
        var name = DBusError.get_remote_error (error) ?? "";
        DBusError.strip_remote_error (error);
        switch (name) {
            case INTERFACE + ".Error.Exists":
                return new Passkeys.Error.INVALID_STATE (error.message);
            case INTERFACE + ".Error.Denied":
            // Its saved data is still locked: the person did not give their password
            case INTERFACE + ".Error.Locked":
                return new Passkeys.Error.NOT_ALLOWED (error.message);
            case INTERFACE + ".Error.NotSupported":
                return new Passkeys.Error.NOT_SUPPORTED (error.message);
            default:
                return error;
        }
    }

    // Returns a RegistrationResponseJSON
    public async string create (string origin, string request, Cancellable? cancellable) throws GLib.Error {
        return yield ceremony ("CreateCredential", origin, request, cancellable);
    }

    // Returns an AuthenticationResponseJSON, from the passkey `credential_id`
    public async string use (string origin, string request, string credential_id, Cancellable? cancellable)
    throws GLib.Error {
        var parsed = Json.from_string (request);
        var allowed = new Json.Object ();
        allowed.set_string_member ("type", "public-key");
        allowed.set_string_member ("id", credential_id);
        var list = new Json.Array ();
        list.add_object_element (allowed);
        parsed.get_object ().set_array_member ("allowCredentials", list);
        return yield ceremony ("GetAssertion", origin, Json.to_string (parsed, false), cancellable);
    }
}
