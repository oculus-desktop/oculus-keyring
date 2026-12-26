/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// The client of the root TPM helper (helper/src/passkey.rs), which has PolicyKit ask for the password or PIN
public class Passkeys.Helper : Object {
    public const string SOCKET = "/run/oculus-passkey.sock";

    public string socket_path { get; construct; }

    public Helper (string socket_path = SOCKET) {
        Object (socket_path: socket_path);
    }

    // Cancelling closes the connection, which takes the password prompt down
    private async string[] call (string[] fields, Cancellable? cancellable) throws GLib.Error {
        var client = new SocketClient ();
        var connection = yield client.connect_async (new UnixSocketAddress (socket_path), cancellable);
        uint8[] answer = {};
        try {
            answer = yield exchange (connection, fields, cancellable);
        } finally {
            // The answer is in, or the request given up: a failure to close changes nothing
            try {
                connection.close ();
            } catch (IOError e) {
                debug ("%s", e.message);
            }
        }
        return parse (answer);
    }

    private async uint8[] exchange (SocketConnection connection, string[] fields, Cancellable? cancellable)
    throws GLib.Error {
        var request = new ByteArray ();
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) {
                request.append ({ 0 });
            }
            request.append (fields[i].data);
        }
        size_t written;
        yield connection.output_stream.write_all_async (request.data, Priority.DEFAULT, cancellable, out written);
        connection.socket.shutdown (false, true);

        var answer = new ByteArray ();
        while (true) {
            var chunk = yield connection.input_stream.read_bytes_async (4096, Priority.DEFAULT, cancellable);
            if (chunk.get_size () == 0) {
                return answer.data;
            }
            answer.append (chunk.get_data ());
        }
    }

    // The fields after "ok"
    private static string[] parse (uint8[] answer) throws Passkeys.Error {
        string[] reply = {};
        var field = new StringBuilder ();
        foreach (var byte in answer) {
            if (byte == 0) {
                reply += field.str;
                field.truncate ();
            } else {
                field.append_c ((char) byte);
            }
        }
        reply += field.str;
        if (reply[0] == "denied") {
            throw new Passkeys.Error.NOT_ALLOWED ("Not confirmed");
        } else if (reply[0] == "unusable") {
            throw new Passkeys.Error.NOT_ALLOWED ("This passkey no longer works on this computer");
        } else if (reply[0] == "unavailable") {
            throw new Passkeys.Error.NOT_SUPPORTED ("This computer has no security chip");
        } else if (reply[0] != "ok") {
            throw new Passkeys.Error.UNKNOWN ("The passkey helper failed");
        }
        return reply[1:reply.length];
    }

    // Whether there is a helper and a security chip for it to use
    public virtual async bool available (Cancellable? cancellable) {
        try {
            var reply = yield call ({ "status" }, cancellable);
            return reply.length == 1 && reply[0] == "yes";
        } catch (GLib.Error e) {
            debug ("No passkey helper: %s", e.message);
            return false;
        }
    }

    // A new key for the site: fills in the TPM's halves and returns the public key (SubjectPublicKeyInfo)
    public async uint8[] create (Passkey passkey, Cancellable? cancellable) throws GLib.Error {
        var reply = yield call ({ "create", passkey.site }, cancellable);
        if (reply.length != 3) {
            throw new Passkeys.Error.UNKNOWN ("The passkey helper gave no key");
        }
        var der = Encoding.from_hex (reply[2]);
        // An uncompressed P-256 point ends it
        if (der.length != 91 || der[26] != 0x04) {
            throw new Passkeys.Error.UNKNOWN ("The passkey helper gave an unknown kind of key");
        }
        passkey.public_part = reply[0];
        passkey.private_part = reply[1];
        return der;
    }

    public async uint8[] sign (Passkey passkey, uint8[] digest, Cancellable? cancellable) throws GLib.Error {
        var reply = yield call (
            { "sign", passkey.site, passkey.public_part, passkey.private_part, Encoding.hex (digest) }, cancellable
        );
        if (reply.length != 1) {
            throw new Passkeys.Error.UNKNOWN ("The passkey helper gave no signature");
        }
        return Encoding.from_hex (reply[0]);
    }
}
