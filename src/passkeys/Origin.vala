/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// Which site (relying party ID) a page at an origin may ask for. The browser says what the origin is; this is the check
// that the page's choice of site belongs to it.
namespace Passkeys.Origin {
    // The site asked for, or the origin's own host when the page names none
    public string site (string origin, string? requested) throws Passkeys.Error {
        Uri uri;
        try {
            uri = Uri.parse (origin, UriFlags.NONE);
        } catch (UriError e) {
            throw new Passkeys.Error.SECURITY ("Not an origin");
        }
        var host = uri.get_host ();
        // Only a scheme, a host and a port, spelled as browsers serialize origins
        var port = uri.get_port ();
        var serialized = "%s://%s%s".printf (uri.get_scheme (), host ?? "", port > 0 ? ":%d".printf (port) : "");
        if (host == null || origin != serialized || !Regex.match_simple ("^[a-z0-9-]+(\\.[a-z0-9-]+)*$", host)) {
            throw new Passkeys.Error.SECURITY ("Not an origin");
        }
        if (uri.get_scheme () != "https" && !(uri.get_scheme () == "http" && host == "localhost")) {
            throw new Passkeys.Error.SECURITY ("Passkeys need a secure site");
        }
        if (Regex.match_simple ("^[0-9.]+$", host)) {
            throw new Passkeys.Error.SECURITY ("An address has no passkeys");
        }
        if (requested == null || requested == host) {
            return host;
        }
        // Otherwise a parent domain of the host, though not one that anyone can register under
        var suffixes = Psl.List.latest ();
        if (!host.has_suffix ("." + requested) || requested.has_prefix (".") || suffixes == null ||
            suffixes.is_public_suffix (requested)) {
            throw new Passkeys.Error.SECURITY ("The page may not ask for this site");
        }
        return requested;
    }
}
