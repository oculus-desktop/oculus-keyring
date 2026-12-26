/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// A page's PublicKeyCredentialCreationOptionsJSON or PublicKeyCredentialRequestOptionsJSON. It is the page's to write,
// so every member's type is checked.
public class Passkeys.Options : Object {
    public string challenge = "";
    public string? rp_id = null;
    public uint8[] user_id = {};
    public string user_name = "";
    public string user_display_name = "";
    // Ids of excludeCredentials or allowCredentials, in base64url
    public GenericArray<string> credentials = new GenericArray<string> ();
    // Those of them that may be on a security key or phone: not said to be built into a computer only
    public GenericArray<string> portable = new GenericArray<string> ();
    // authenticatorAttachment: "platform", "cross-platform" or either
    public string? attachment = null;
    // Whether the kind of key this computer makes will do
    public bool es256 = true;
    public bool wants_credential_properties = false;

    private static Json.Object parse (string json) throws Passkeys.Error {
        var parser = new Json.Parser ();
        try {
            parser.load_from_data (json);
        } catch (GLib.Error e) {
            throw new Passkeys.Error.TYPE ("The options are not JSON");
        }
        var root = parser.get_root ();
        if (root == null || root.get_node_type () != Json.NodeType.OBJECT) {
            throw new Passkeys.Error.TYPE ("The options are not an object");
        }
        return root.get_object ();
    }

    private static string? text (Json.Object object, string name) {
        var node = object.get_member (name);
        if (node == null || node.get_node_type () != Json.NodeType.VALUE || node.get_value_type () != typeof (string)) {
            return null;
        }
        return node.get_string ();
    }

    private static string required (Json.Object object, string name) throws Passkeys.Error {
        var value = text (object, name);
        if (value == null) {
            throw new Passkeys.Error.TYPE ("%s is missing".printf (name));
        }
        return value;
    }

    private static Json.Object? child (Json.Object object, string name) {
        var node = object.get_member (name);
        return node != null && node.get_node_type () == Json.NodeType.OBJECT ? node.get_object () : null;
    }

    private static GenericArray<Json.Object> list (Json.Object object, string name) throws Passkeys.Error {
        var found = new GenericArray<Json.Object> ();
        var node = object.get_member (name);
        if (node == null || node.get_node_type () != Json.NodeType.ARRAY) {
            return found;
        }
        foreach (var element in node.get_array ().get_elements ()) {
            if (element.get_node_type () != Json.NodeType.OBJECT) {
                throw new Passkeys.Error.TYPE ("%s is not a list of objects".printf (name));
            }
            found.add (element.get_object ());
        }
        return found;
    }

    private static bool internal_only (Json.Object descriptor) throws Passkeys.Error {
        var node = descriptor.get_member ("transports");
        if (node == null || node.get_node_type () != Json.NodeType.ARRAY || node.get_array ().get_length () == 0) {
            return false;
        }
        foreach (var each in node.get_array ().get_elements ()) {
            if (each.get_node_type () != Json.NodeType.VALUE || each.get_string () != "internal") {
                return false;
            }
        }
        return true;
    }

    private void read_credentials (Json.Object root, string name) throws Passkeys.Error {
        foreach (var descriptor in list (root, name).data) {
            var id = required (descriptor, "id");
            // The form ids are stored in, however the page padded it
            var stored = Encoding.base64url (Encoding.from_base64url (id));
            credentials.add (stored);
            if (!internal_only (descriptor)) {
                portable.add (stored);
            }
        }
    }

    private void read_challenge (Json.Object root) throws Passkeys.Error {
        challenge = Encoding.base64url (Encoding.from_base64url (required (root, "challenge")));
    }

    public static Options for_creation (string json) throws Passkeys.Error {
        var root = parse (json);
        var options = new Options ();
        options.read_challenge (root);

        var rp = child (root, "rp");
        var user = child (root, "user");
        if (rp == null || user == null) {
            throw new Passkeys.Error.TYPE ("rp and user are required");
        }
        options.rp_id = text (rp, "id");
        options.user_id = Encoding.from_base64url (required (user, "id"));
        if (options.user_id.length > 64) {
            throw new Passkeys.Error.TYPE ("user.id is too long");
        }
        options.user_name = required (user, "name");
        options.user_display_name = text (user, "displayName") ?? "";

        // An empty list means the defaults, which include ES256
        var algorithms = list (root, "pubKeyCredParams");
        options.es256 = algorithms.length == 0;
        foreach (var each in algorithms.data) {
            var node = each.get_member ("alg");
            if (node != null && node.get_value_type () == typeof (int64) && node.get_int () == -7) {
                options.es256 = true;
            }
        }

        var selection = child (root, "authenticatorSelection");
        if (selection != null) {
            options.attachment = text (selection, "authenticatorAttachment");
        }
        var extensions = child (root, "extensions");
        if (extensions != null) {
            var node = extensions.get_member ("credProps");
            options.wants_credential_properties =
                node != null && node.get_value_type () == typeof (bool) && node.get_boolean ();
        }
        options.read_credentials (root, "excludeCredentials");
        return options;
    }

    public static Options for_request (string json) throws Passkeys.Error {
        var root = parse (json);
        var options = new Options ();
        options.read_challenge (root);
        options.rp_id = text (root, "rpId");
        options.read_credentials (root, "allowCredentials");
        return options;
    }
}
