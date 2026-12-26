/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// What xdg-desktop-portal calls for its Credential portal (in place of credentialsd, whose bus name it has built in)

[DBus (name = "org.freedesktop.impl.portal.Request")]
public class Passkeys.Request : Object {
    private Cancellable cancellable;
    private string portal;

    public Request (Cancellable cancellable, string portal) {
        this.cancellable = cancellable;
        this.portal = portal;
    }

    public void close (BusName sender) throws GLib.Error {
        if (sender != portal) {
            throw new DBusError.ACCESS_DENIED ("Only the portal closes requests");
        }
        cancellable.cancel ();
    }
}

[DBus (name = "org.freedesktop.handler.portal.experimental.Credential")]
public class Passkeys.Service : Object {
    public const string BUS_NAME = "xyz.iinuwa.credentialsd.Credentials";
    public const string OBJECT_PATH = "/org/freedesktop/portal/desktop";
    // Apps trusted to say which site a page is: they can ask for any one
    private const string[] BROWSERS = { "com.oculusdesktop.web" };

    [DBus (name = "version")]
    public uint version { get { return 1; } }

    private DBusConnection connection;
    private Flow flow;

    public Service (DBusConnection connection, Flow flow) {
        this.connection = connection;
        this.flow = flow;
    }

    // The app ID in a call can only be trusted because the portal, not the app, wrote it
    private async void check_caller (string sender, string app_id) throws GLib.Error {
        var reply = yield connection.call (
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner",
            new Variant ("(s)", "org.freedesktop.portal.Desktop"), new VariantType ("(s)"), DBusCallFlags.NONE, -1
        );
        string owner;
        reply.get ("(s)", out owner);
        if (sender != owner) {
            throw new DBusError.ACCESS_DENIED ("Only the desktop portal may call this");
        }
        if (!(app_id in BROWSERS)) {
            throw new DBusError.ACCESS_DENIED ("%s may not use passkeys", app_id == "" ? "This app" : app_id);
        }
    }

    private static string option (HashTable<string, Variant> options, string name) throws Passkeys.Error {
        var value = options[name];
        if (value == null || !(value.is_of_type (VariantType.STRING) || value.is_of_type (VariantType.OBJECT_PATH))) {
            throw new Passkeys.Error.TYPE ("%s is missing".printf (name));
        }
        return value.get_string ();
    }

    // Exports the request at the portal's handle, so that closing it cancels
    private uint export (HashTable<string, Variant> options, Cancellable cancellable, string portal) throws GLib.Error {
        if (options["handle"] == null) {
            return 0;
        }
        return connection.register_object (option (options, "handle"), new Request (cancellable, portal));
    }

    private static void fail (GLib.Error error, Cancellable cancellable, out uint response,
                              HashTable<string, Variant> results) {
        // 1: the person cancelled or did not confirm; 2: anything else
        response = cancellable.is_cancelled () || (error is Passkeys.Error.NOT_ALLOWED) ? 1 : 2;
        results["error"] = new Variant.string (Passkeys.Error.name_of (error));
        message ("Passkey request refused: %s", error.message);
    }

    public async void create_credential (
        string parent_window, string origin, string type, HashTable<string, Variant> options, string app_id,
        BusName sender, out uint response, out HashTable<string, Variant> results
    ) throws GLib.Error {
        response = 2;
        results = new HashTable<string, Variant> (str_hash, str_equal);
        yield check_caller (sender, app_id);

        var cancellable = new Cancellable ();
        var request = export (options, cancellable, sender);
        try {
            if (type != "publicKey" || options.contains ("top_origin")) {
                throw new Passkeys.Error.NOT_SUPPORTED ("Only passkeys, and only from the page itself");
            }
            var json = yield flow.register (origin, option (options, "public_key"), parent_window, cancellable);
            results["type"] = new Variant.string ("publicKey");
            results["registration_response_json"] = new Variant.string (json);
            response = 0;
        } catch (GLib.Error e) {
            fail (e, cancellable, out response, results);
        } finally {
            if (request != 0) {
                connection.unregister_object (request);
            }
        }
    }

    public async void get_credential (
        string parent_window, string origin, HashTable<string, Variant> options, string app_id,
        BusName sender, out uint response, out HashTable<string, Variant> results
    ) throws GLib.Error {
        response = 2;
        results = new HashTable<string, Variant> (str_hash, str_equal);
        yield check_caller (sender, app_id);

        var cancellable = new Cancellable ();
        var request = export (options, cancellable, sender);
        try {
            if (options.contains ("top_origin")) {
                throw new Passkeys.Error.NOT_SUPPORTED ("Only from the page itself");
            }
            var json = yield flow.sign_in (origin, option (options, "public_key"), parent_window, cancellable);
            results["type"] = new Variant.string ("publicKey");
            results["authentication_response_json"] = new Variant.string (json);
            response = 0;
        } catch (GLib.Error e) {
            fail (e, cancellable, out response, results);
        } finally {
            if (request != 0) {
                connection.unregister_object (request);
            }
        }
    }
}
