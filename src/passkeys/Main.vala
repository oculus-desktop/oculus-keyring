/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// oculus-passkeys, started by D-Bus when the portal first calls
public static int main (string[] args) {
    Intl.setlocale (LocaleCategory.ALL, "");
    // Without a display, only what needs no dialog works
    if (Gtk.init_check ()) {
        Granite.init ();
    }
    var loop = new MainLoop ();
    var status = 0;
    Bus.own_name (
        BusType.SESSION, Passkeys.Service.BUS_NAME, BusNameOwnerFlags.NONE,
        (connection) => {
            var authenticator = new Passkeys.Authenticator (new Passkeys.Store (), new Passkeys.Helper ());
            try {
                connection.register_object (
                    Passkeys.Service.OBJECT_PATH,
                    new Passkeys.Service (connection, new Passkeys.Flow (authenticator))
                );
            } catch (IOError e) {
                warning ("Cannot offer passkeys: %s", e.message);
                status = 1;
                loop.quit ();
            }
        },
        null,
        () => {
            status = 1;
            loop.quit ();
        }
    );
    loop.run ();
    return status;
}
