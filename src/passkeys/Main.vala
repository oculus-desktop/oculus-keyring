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
            var flow = new Passkeys.Flow (authenticator);
            flow.sync = new Passkeys.CloudSync (connection, new Settings ("com.oculusdesktop.keyring"));
            flow.mauborgne = new Passkeys.Mauborgne (connection);
            try {
                connection.register_object (Passkeys.CloudSync.OBJECT_PATH, flow.sync);
                connection.register_object (
                    Passkeys.Service.OBJECT_PATH,
                    new Passkeys.Service (connection, flow)
                );
            } catch (IOError e) {
                warning ("Cannot offer passkeys: %s", e.message);
                status = 1;
                loop.quit ();
            }
            // Offered where it can be: the passkeys work without it
            Bus.own_name_on_connection (connection, Passkeys.CloudSync.BUS_NAME, BusNameOwnerFlags.NONE);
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
