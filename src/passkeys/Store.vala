/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// The passkeys in the login keyring
public class Passkeys.Store : Object {
    // Named, so that no other library's items are ever taken for passkeys
    private Secret.Schema schema = new Secret.Schema (
        Passkey.SCHEMA, Secret.SchemaFlags.NONE,
        "rp-id", Secret.SchemaAttributeType.STRING,
        "credential-id", Secret.SchemaAttributeType.STRING,
        "user-id", Secret.SchemaAttributeType.STRING,
        "user-name", Secret.SchemaAttributeType.STRING,
        "user-display-name", Secret.SchemaAttributeType.STRING,
        "created", Secret.SchemaAttributeType.STRING
    );

    public async void save (Passkey passkey, Cancellable? cancellable) throws GLib.Error {
        var parts = new Json.Object ();
        parts.set_string_member ("public", passkey.public_part);
        parts.set_string_member ("private", passkey.private_part);
        var node = new Json.Node (Json.NodeType.OBJECT);
        node.set_object (parts);

        var label = "Passkey for %s (%s)".printf (passkey.site, passkey.user_name);
        yield Secret.password_storev (
            schema, passkey.attributes (), Secret.COLLECTION_DEFAULT, label, Json.to_string (node, false), cancellable
        );
    }

    // The site's passkeys, newest first
    public async GenericArray<Passkey> find (string site, Cancellable? cancellable) throws GLib.Error {
        var wanted = new HashTable<string, string> (str_hash, str_equal);
        wanted["rp-id"] = site;
        var items = yield Secret.password_searchv (
            schema, wanted, Secret.SearchFlags.ALL | Secret.SearchFlags.UNLOCK, cancellable
        );
        var found = new GenericArray<Passkey> ();
        foreach (var item in items) {
            var secret = yield item.retrieve_secret (cancellable);
            unowned string? text = secret != null ? secret.get_text () : null;
            var passkey = Passkey.from_attributes (item.get_attributes ());
            if (text == null) {
                continue;
            }
            var parser = new Json.Parser ();
            parser.load_from_data (text);
            var parts = parser.get_root ().get_object ();
            passkey.public_part = parts.get_string_member ("public");
            passkey.private_part = parts.get_string_member ("private");
            found.add (passkey);
        }
        found.sort_with_data ((a, b) => a.created > b.created ? -1 : a.created < b.created ? 1 : 0);
        return found;
    }

    public async void remove (Passkey passkey, Cancellable? cancellable) throws GLib.Error {
        var wanted = new HashTable<string, string> (str_hash, str_equal);
        wanted["credential-id"] = passkey.credential_id;
        yield Secret.password_clearv (schema, wanted, cancellable);
    }
}
