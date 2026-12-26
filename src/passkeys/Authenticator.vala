/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// The authenticator built into this computer (WebAuthn level 3): ES256 keys held by the TPM, discoverable, verified by
// password or PIN, never backed up, with no attestation.
public class Passkeys.Authenticator : Object {
    private const uint8 USER_PRESENT = 0x01;
    private const uint8 USER_VERIFIED = 0x04;
    private const uint8 ATTESTED_DATA = 0x40;

    public Store store { get; construct; }
    public Helper helper { get; construct; }

    public Authenticator (Store store, Helper helper) {
        Object (store: store, helper: helper);
    }

    private static uint8[] client_data (string type, string challenge, string origin) {
        var object = new Json.Object ();
        object.set_string_member ("type", type);
        object.set_string_member ("challenge", challenge);
        object.set_string_member ("origin", origin);
        object.set_boolean_member ("crossOrigin", false);
        return to_json (object).data;
    }

    private static string to_json (Json.Object object) {
        var node = new Json.Node (Json.NodeType.OBJECT);
        node.set_object (object);
        return Json.to_string (node, false);
    }

    // rpIdHash, flags and a signature counter that stays 0
    private static ByteArray authenticator_data (string site, uint8 flags) {
        var data = new ByteArray ();
        data.append (Encoding.sha256 (site.data));
        data.append ({ flags, 0, 0, 0, 0 });
        return data;
    }

    private static Json.Object credential_object (string id, Json.Object response, Json.Object extensions) {
        var credential = new Json.Object ();
        credential.set_string_member ("id", id);
        credential.set_string_member ("rawId", id);
        credential.set_string_member ("type", "public-key");
        credential.set_string_member ("authenticatorAttachment", "platform");
        credential.set_object_member ("clientExtensionResults", extensions);
        credential.set_object_member ("response", response);
        return credential;
    }

    // Returns a RegistrationResponseJSON
    public async string register (string origin, Options options, Cancellable? cancellable) throws GLib.Error {
        var site = Origin.site (origin, options.rp_id);
        var existing = yield store.find (site, cancellable);
        var passkey = new Passkey () {
            site = site,
            user_id = Encoding.base64url (options.user_id),
            user_name = options.user_name,
            user_display_name = options.user_display_name,
            created = new DateTime.now_utc ().to_unix ()
        };

        foreach (var each in existing.data) {
            if (options.credentials.find_with_equal_func (each.credential_id, str_equal)) {
                // Only said once it is known to be the person, so that a page cannot probe for accounts
                yield helper.create (passkey, cancellable);
                throw new Passkeys.Error.INVALID_STATE ("This computer already has a passkey for this account");
            }
        }

        var der = yield helper.create (passkey, cancellable);
        var id = new uint8[32];
        for (int i = 0; i < id.length; i += 4) {
            var random = random_word ();
            Memory.copy ((uint8*) id + i, &random, 4);
        }
        passkey.credential_id = Encoding.base64url (id);

        var cose = new Cbor ();
        cose.map (5)
            .integer (1).integer (2)
            .integer (3).integer (-7)
            .integer (-1).integer (1)
            .integer (-2).data (der[27:59])
            .integer (-3).data (der[59:91]);

        var auth_data = authenticator_data (site, USER_PRESENT | USER_VERIFIED | ATTESTED_DATA);
        // No AAGUID, since nothing is attested
        auth_data.append (new uint8[16]);
        auth_data.append ({ 0, (uint8) id.length });
        auth_data.append (id);
        auth_data.append (cose.end ());

        var attestation = new Cbor ();
        attestation.map (3)
            .text ("fmt").text ("none")
            .text ("attStmt").map (0)
            .text ("authData").data (auth_data.data);

        yield store.save (passkey, cancellable);
        // One passkey per account: the new one takes the old one's place
        foreach (var each in existing.data) {
            if (each.user_id == passkey.user_id) {
                yield store.remove (each, cancellable);
            }
        }

        var response = new Json.Object ();
        response.set_string_member (
            "clientDataJSON", Encoding.base64url (client_data ("webauthn.create", options.challenge, origin))
        );
        response.set_string_member ("authenticatorData", Encoding.base64url (auth_data.data));
        var transports = new Json.Array ();
        transports.add_string_element ("internal");
        response.set_array_member ("transports", transports);
        response.set_string_member ("publicKey", Encoding.base64url (der));
        response.set_int_member ("publicKeyAlgorithm", -7);
        response.set_string_member ("attestationObject", Encoding.base64url (attestation.end ()));

        var extensions = new Json.Object ();
        if (options.wants_credential_properties) {
            var properties = new Json.Object ();
            properties.set_boolean_member ("rk", true);
            extensions.set_object_member ("credProps", properties);
        }
        return to_json (credential_object (passkey.credential_id, response, extensions));
    }

    // Random bytes from the kernel: GLib.Random is not for secrets
    private static uint32 random_word () throws GLib.Error {
        var stream = File.new_for_path ("/dev/urandom").read ();
        uint8 bytes[4];
        size_t read;
        stream.read_all (bytes, out read);
        return bytes[0] | ((uint32) bytes[1] << 8) | ((uint32) bytes[2] << 16) | ((uint32) bytes[3] << 24);
    }

    // The site's passkeys here that the page will take, newest first
    public async GenericArray<Passkey> usable (string site, Options options, Cancellable? cancellable)
    throws GLib.Error {
        var usable = new GenericArray<Passkey> ();
        foreach (var each in (yield store.find (site, cancellable)).data) {
            if (options.credentials.length == 0 ||
                options.credentials.find_with_equal_func (each.credential_id, str_equal)) {
                usable.add (each);
            }
        }
        return usable;
    }

    // Returns an AuthenticationResponseJSON
    public async string authenticate (string origin, Options options, Passkey passkey, Cancellable? cancellable)
    throws GLib.Error {
        var site = Origin.site (origin, options.rp_id);
        var client_data_json = client_data ("webauthn.get", options.challenge, origin);
        var auth_data = authenticator_data (site, USER_PRESENT | USER_VERIFIED);
        var signed = new ByteArray ();
        signed.append (auth_data.data);
        signed.append (Encoding.sha256 (client_data_json));
        var signature = yield helper.sign (passkey, Encoding.sha256 (signed.data), cancellable);

        var response = new Json.Object ();
        response.set_string_member ("clientDataJSON", Encoding.base64url (client_data_json));
        response.set_string_member ("authenticatorData", Encoding.base64url (auth_data.data));
        response.set_string_member ("signature", Encoding.base64url (signature));
        response.set_string_member ("userHandle", passkey.user_id);
        return to_json (credential_object (passkey.credential_id, response, new Json.Object ()));
    }
}
