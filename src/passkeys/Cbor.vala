/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// The little of CBOR (RFC 8949) that WebAuthn's attestation object and COSE keys need, written in canonical order
// by the caller
public class Passkeys.Cbor {
    private ByteArray bytes = new ByteArray ();

    private void head (uint8 major, uint64 value) {
        uint8 kind = major << 5;
        if (value < 24) {
            bytes.append ({ kind | (uint8) value });
            return;
        }
        int size = value <= uint8.MAX ? 1 : value <= uint16.MAX ? 2 : value <= uint32.MAX ? 4 : 8;
        uint8 extra = size == 1 ? 24 : size == 2 ? 25 : size == 4 ? 26 : 27;
        bytes.append ({ kind | extra });
        for (int i = size - 1; i >= 0; i--) {
            bytes.append ({ (uint8) (value >> (8 * i)) });
        }
    }

    public unowned Cbor integer (int64 value) {
        if (value >= 0) {
            head (0, value);
        } else {
            head (1, -1 - value);
        }
        return this;
    }

    public unowned Cbor data (uint8[] value) {
        head (2, value.length);
        bytes.append (value);
        return this;
    }

    public unowned Cbor text (string value) {
        head (3, value.length);
        bytes.append (value.data);
        return this;
    }

    // Followed by `pairs` keys and values
    public unowned Cbor map (uint pairs) {
        head (5, pairs);
        return this;
    }

    public uint8[] end () {
        return bytes.data;
    }
}
