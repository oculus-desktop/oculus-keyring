/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

namespace Passkeys.Encoding {
    // Base64 with the URL alphabet and no padding, as WebAuthn's JSON has it
    public string base64url (uint8[] data) {
        if (data.length == 0) {
            return "";
        }
        return Base64.encode (data).replace ("+", "-").replace ("/", "_").replace ("=", "");
    }

    public uint8[] from_base64url (string text) throws Passkeys.Error {
        if (!Regex.match_simple ("^[A-Za-z0-9_-]+={0,2}$", text)) {
            throw new Passkeys.Error.TYPE ("Not base64url");
        }
        var standard = new StringBuilder (text.replace ("=", "").replace ("-", "+").replace ("_", "/"));
        while (standard.len % 4 != 0) {
            standard.append_c ('=');
        }
        return Base64.decode (standard.str);
    }

    public string hex (uint8[] data) {
        var text = new StringBuilder ();
        foreach (var byte in data) {
            text.append_printf ("%02x", byte);
        }
        return text.str;
    }

    public uint8[] from_hex (string text) throws Passkeys.Error {
        if (!Regex.match_simple ("^([0-9a-f]{2})*$", text)) {
            throw new Passkeys.Error.UNKNOWN ("Not hexadecimal");
        }
        var data = new uint8[text.length / 2];
        for (int i = 0; i < data.length; i++) {
            data[i] = (uint8) (text[2 * i].xdigit_value () * 16 + text[2 * i + 1].xdigit_value ());
        }
        return data;
    }

    public uint8[] sha256 (uint8[] data) {
        var checksum = new Checksum (ChecksumType.SHA256);
        checksum.update (data, data.length);
        var digest = new uint8[32];
        size_t length = digest.length;
        checksum.get_digest (digest, ref length);
        return digest;
    }
}
