/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// Named after the DOMException the page gets
public errordomain Passkeys.Error {
    NOT_ALLOWED,
    SECURITY,
    NOT_SUPPORTED,
    INVALID_STATE,
    TYPE,
    UNKNOWN;

    public static string name_of (GLib.Error error) {
        if (error is Passkeys.Error.SECURITY) {
            return "SecurityError";
        } else if (error is Passkeys.Error.NOT_SUPPORTED) {
            return "NotSupportedError";
        } else if (error is Passkeys.Error.INVALID_STATE) {
            return "InvalidStateError";
        } else if (error is Passkeys.Error.TYPE) {
            return "TypeError";
        } else if (error is Passkeys.Error.NOT_ALLOWED || error is IOError.CANCELLED) {
            return "NotAllowedError";
        }
        return "UnknownError";
    }
}
