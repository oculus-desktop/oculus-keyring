/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

public class Keyring.Application : Gtk.Application {
    public Application () {
        Object (application_id: "com.oculusdesktop.keyring", flags: ApplicationFlags.DEFAULT_FLAGS);
    }

    protected override void startup () {
        base.startup ();
        Granite.init ();

        var quit_action = new SimpleAction ("quit", null);
        quit_action.activate.connect (() => {
            if (active_window != null) {
                active_window.close ();
            }
        });
        add_action (quit_action);

        set_accels_for_action ("app.quit", { "<Control>q" });
        set_accels_for_action ("win.search", { "<Control>f" });
        set_accels_for_action ("win.undo", { "<Control>z" });
        set_accels_for_action ("win.lock", { "<Control>l" });
        set_accels_for_action ("win.preferences", { "<Control>comma" });
    }

    protected override void activate () {
        if (active_window != null) {
            active_window.present ();
            return;
        }

        var window = new MainWindow (this);
        var settings = new Settings ("com.oculusdesktop.keyring");
        settings.bind ("window-width", window, "default-width", SettingsBindFlags.DEFAULT);
        settings.bind ("window-height", window, "default-height", SettingsBindFlags.DEFAULT);
        if (settings.get_boolean ("window-maximized")) {
            window.maximize ();
        }
        settings.bind ("window-maximized", window, "maximized", SettingsBindFlags.SET);
        window.present ();
    }

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");
        return new Application ().run (args);
    }
}
