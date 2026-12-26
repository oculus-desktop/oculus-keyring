/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// One passkey held on this computer, as it is kept in the login keyring. The keyring manager reads these too.
public class Passkeys.Passkey : Object {
    public const string SCHEMA = "com.oculusdesktop.Passkey";

    public string site { get; set; default = ""; }
    // In base64url
    public string credential_id { get; set; default = ""; }
    public string user_id { get; set; default = ""; }
    public string user_name { get; set; default = ""; }
    public string user_display_name { get; set; default = ""; }
    // Seconds since 1970
    public int64 created { get; set; }
    // The TPM's halves of the key, in hexadecimal: the item's secret, though of no use without the TPM helper
    public string public_part { get; set; default = ""; }
    public string private_part { get; set; default = ""; }

    public HashTable<string, string> attributes () {
        var table = new HashTable<string, string> (str_hash, str_equal);
        table["rp-id"] = site;
        table["credential-id"] = credential_id;
        table["user-id"] = user_id;
        table["user-name"] = user_name;
        table["user-display-name"] = user_display_name;
        table["created"] = created.to_string ();
        return table;
    }

    public static Passkey from_attributes (HashTable<string, string> table) {
        return new Passkey () {
            site = table["rp-id"] ?? "",
            credential_id = table["credential-id"] ?? "",
            user_id = table["user-id"] ?? "",
            user_name = table["user-name"] ?? "",
            user_display_name = table["user-display-name"] ?? "",
            created = int64.parse (table["created"] ?? "0")
        };
    }
}
