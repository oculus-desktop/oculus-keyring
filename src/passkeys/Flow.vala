/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// Resumes a waiting method once, from the main loop, however many ask for it. Each asking holds this until it has run.
public class Passkeys.Waker : Object {
    private SourceFunc? resume;

    public Waker (owned SourceFunc resume) {
        this.resume = (owned) resume;
    }

    public void wake () {
        Idle.add (() => {
            if (resume != null) {
                SourceFunc once = (owned) resume;
                once ();
            }
            return Source.REMOVE;
        });
    }
}

// One request from start to answer: where the passkey is to be, then the dialogs that go with it
public class Passkeys.Flow : Object {
    private enum Place {
        COMPUTER,
        MAUBORGNE,
        KEY,
        PHONE
    }

    private class Way {
        public Place place;
        public Passkey? passkey;
        public Choice choice;
        public string credential_id = "";

        public Way (Place place, Choice choice, Passkey? passkey = null) {
            this.place = place;
            this.choice = choice;
            this.passkey = passkey;
        }
    }

    public Authenticator authenticator { get; construct; }
    // Null where there is nothing to sync with
    public CloudSync? sync = null;
    public Mauborgne? mauborgne = null;

    public Flow (Authenticator authenticator) {
        Object (authenticator: authenticator);
    }

    // What a test stands in for
    protected virtual Dialog create_dialog (string parent_window) throws GLib.Error {
        if (Gdk.Display.get_default () == null) {
            throw new Passkeys.Error.NOT_ALLOWED ("There is no display to ask on");
        }
        return new Dialog (parent_window);
    }

    protected virtual External create_external () {
        return new External ();
    }

    protected virtual bool has_bluetooth () {
        return OculusWebauthn.has_bluetooth ();
    }

    // Offers syncing if that is still to be asked; whether Mauborgne is to be used
    private async bool synced (string parent_window, Cancellable cancellable) throws GLib.Error {
        if (sync == null || mauborgne == null) {
            return false;
        }
        try {
            return yield sync.consider (parent_window, cancellable);
        } catch (GLib.Error e) {
            if (e is IOError.CANCELLED) {
                throw e;
            }
            // The request goes on with what this computer has
            warning ("Could not turn on syncing: %s", e.message);
            return false;
        }
    }

    private static Way key_way () {
        return new Way (Place.KEY, new Choice (
            _("Security key"), _("A key you plug in"), "media-removable"
        ));
    }

    private static Way phone_way () {
        return new Way (Place.PHONE, new Choice (
            _("Phone or tablet"), _("Scan a QR code with it"), "phone"
        ));
    }

    // Returns a RegistrationResponseJSON
    public async string register (string origin, string public_key, string parent_window, Cancellable cancellable)
    throws GLib.Error {
        var options = Options.for_creation (public_key);
        var site = Origin.site (origin, options.rp_id);

        var ways = new GenericArray<Way> ();
        var in_mauborgne = false;
        if (yield synced (parent_window, cancellable)) {
            if (options.attachment != "cross-platform") {
                ways.add (new Way (Place.MAUBORGNE, new Choice (
                    "Mauborgne", _("On all your computers and your phone"), "com.oculusdesktop.keyring.mauborgne"
                )));
                in_mauborgne = true;
            }
        }
        if (options.attachment != "cross-platform" && options.es256 && yield authenticator.helper.available (cancellable)) {
            ways.add (new Way (Place.COMPUTER, new Choice (
                _("This computer"), in_mauborgne ? _("Most secure; stays only here")
                    : _("Confirm with your password or PIN"), "computer"
            )));
        }
        if (options.attachment != "platform") {
            ways.add (key_way ());
            if (has_bluetooth ()) {
                ways.add (phone_way ());
            }
        }
        if (ways.length == 0) {
            throw new Passkeys.Error.NOT_SUPPORTED ("Nothing here can make the passkey the site asks for");
        }

        Dialog? dialog = null;
        try {
            var way = ways[0];
            // Alone, this computer needs no question: the password prompt asks enough
            if (ways.length > 1) {
                dialog = create_dialog (parent_window);
                way = yield ask (dialog, _("Create a passkey for %s").printf (site),
                                 _("Choose where to keep it."), ways, cancellable);
            }
            if (way.place == Place.MAUBORGNE) {
                if (dialog != null) {
                    dialog.hide ();
                }
                return yield mauborgne.create (origin, public_key, cancellable);
            }
            if (way.place == Place.COMPUTER) {
                if (dialog != null) {
                    dialog.hide ();
                }
                try {
                    return yield authenticator.register (origin, options, cancellable);
                } catch (Passkeys.Error e) {
                    if (e is Passkeys.Error.INVALID_STATE) {
                        dialog = dialog ?? create_dialog (parent_window);
                        yield tell (dialog, _("You already have a passkey"),
                                    _("This computer already has a passkey for this account on %s.").printf (site),
                                    cancellable);
                    }
                    throw e;
                }
            }
            dialog = dialog ?? create_dialog (parent_window);
            return yield elsewhere (dialog, way.place == Place.PHONE, true, site, origin, public_key, cancellable);
        } finally {
            if (dialog != null) {
                dialog.destroy ();
            }
        }
    }

    // Returns an AuthenticationResponseJSON
    public async string sign_in (string origin, string public_key, string parent_window, Cancellable cancellable)
    throws GLib.Error {
        var options = Options.for_request (public_key);
        var site = Origin.site (origin, options.rp_id);

        var ways = new GenericArray<Way> ();
        var shared = new GenericArray<Synced> ();
        if (yield synced (parent_window, cancellable)) {
            try {
                // Mauborgne lists by the host it is given, and a page may sign in for a site above its own
                foreach (var each in (yield mauborgne.list ("https://" + site, cancellable)).data) {
                    if (options.credentials.length == 0
                        || options.credentials.find_with_equal_func (each.credential_id, str_equal)) {
                        shared.add (each);
                    }
                }
            } catch (GLib.Error e) {
                if (e is IOError.CANCELLED) {
                    throw e;
                }
                warning ("Could not ask Mauborgne: %s", e.message);
            }
        }
        foreach (var each in shared.data) {
            var way = new Way (Place.MAUBORGNE, new Choice (
                each.user_name, _("%s, in Mauborgne").printf (each.user_name), "com.oculusdesktop.keyring.mauborgne"
            ));
            way.credential_id = each.credential_id;
            ways.add (way);
        }
        var passkeys = yield authenticator.usable (site, options, cancellable);
        foreach (var passkey in passkeys.data) {
            var name = passkey.user_display_name != "" ? passkey.user_display_name : passkey.user_name;
            ways.add (new Way (Place.COMPUTER, new Choice (
                name, _("%s, on this computer").printf (passkey.user_name), "computer"
            ), passkey));
        }
        // An id only this computer has can be nowhere else
        var ids = new GenericSet<string> (str_hash, str_equal);
        foreach (var passkey in passkeys.data) {
            ids.add (passkey.credential_id);
        }
        foreach (var each in shared.data) {
            ids.add (each.credential_id);
        }
        bool elsewhere_possible = options.credentials.length == 0;
        foreach (var id in options.portable.data) {
            elsewhere_possible = elsewhere_possible || !ids.contains (id);
        }
        if (elsewhere_possible) {
            ways.add (key_way ());
            if (has_bluetooth ()) {
                ways.add (phone_way ());
            }
        }
        if (ways.length == 0) {
            throw new Passkeys.Error.NOT_ALLOWED ("No passkey for this site");
        }

        Dialog? dialog = null;
        try {
            var way = ways[0];
            if (ways.length > 1) {
                dialog = create_dialog (parent_window);
                way = yield ask (dialog, _("Sign in to %s").printf (site), _("Choose a passkey."), ways, cancellable);
            }
            if (way.place == Place.MAUBORGNE) {
                if (dialog != null) {
                    dialog.hide ();
                }
                return yield mauborgne.use (origin, public_key, way.credential_id, cancellable);
            }
            if (way.place == Place.COMPUTER) {
                if (dialog != null) {
                    dialog.hide ();
                }
                return yield authenticator.authenticate (origin, options, way.passkey, cancellable);
            }
            dialog = dialog ?? create_dialog (parent_window);
            return yield elsewhere (dialog, way.place == Place.PHONE, false, site, origin, public_key, cancellable);
        } finally {
            if (dialog != null) {
                dialog.destroy ();
            }
        }
    }

    private async Way ask (Dialog dialog, string primary, string secondary, GenericArray<Way> ways,
                           Cancellable cancellable) throws GLib.Error {
        var choices = new GenericArray<Choice> ();
        foreach (var way in ways.data) {
            choices.add (way.choice);
        }
        dialog.show_choices (primary, secondary, choices);
        var picked = yield answer (dialog, cancellable);
        // Once cancelled, answer () gives 0 whatever it returns: an async method that takes a Cancellable and throws
        // nothing has no result then
        if (picked < 0 || cancellable.is_cancelled ()) {
            throw new Passkeys.Error.NOT_ALLOWED ("Dismissed");
        }
        return ways[picked];
    }

    private async void tell (Dialog dialog, string primary, string secondary, Cancellable cancellable) {
        if (!cancellable.is_cancelled ()) {
            dialog.show_message (primary, secondary);
            yield answer (dialog, cancellable);
        }
    }

    // The row picked, or -1 once dismissed or cancelled
    private async int answer (Dialog dialog, Cancellable cancellable) {
        if (cancellable.is_cancelled ()) {
            return -1;
        }
        var picked = -1;
        SourceFunc resume = answer.callback;
        var waker = new Waker ((owned) resume);
        var picks = dialog.picked.connect ((index) => {
            picked = (int) index;
            waker.wake ();
        });
        var dismissals = dialog.dismissed.connect (() => waker.wake ());
        var cancels = cancellable.cancelled.connect (() => waker.wake ());
        yield;
        dialog.disconnect (picks);
        dialog.disconnect (dismissals);
        cancellable.disconnect (cancels);
        return cancellable.is_cancelled () ? -1 : picked;
    }

    // A security key or phone, with the dialog following what it asks
    private async string elsewhere (Dialog dialog, bool phone, bool create, string site, string origin,
                                    string public_key, Cancellable cancellable) throws GLib.Error {
        var external = create_external ();
        string? response = null;
        string? reason = null;
        var title = create ? _("Create a passkey for %s").printf (site) : _("Sign in to %s").printf (site);
        SourceFunc resume = elsewhere.callback;

        var events = external.event.connect ((kind, detail) => {
            switch (kind) {
                case "insert":
                    dialog.show_waiting (title, _("Insert your security key."));
                    break;
                case "select":
                    dialog.show_waiting (title, _("Touch the security key you want to use."));
                    break;
                case "touch":
                    dialog.show_waiting (title, _("Touch your security key."));
                    break;
                case "pin":
                    var again = detail == "" ? _("Enter the PIN of your security key.") :
                        ngettext ("Enter the PIN of your security key. %s try left.",
                                  "Enter the PIN of your security key. %s tries left.",
                                  (ulong) int.parse (detail)).printf (detail);
                    dialog.show_pin (title, again, false);
                    break;
                case "pin-not-set":
                    dialog.show_pin (title, _("Your security key needs a PIN. Choose one of at least 4 characters."), true);
                    break;
                case "qr":
                    dialog.show_qr (title, _("Scan this with the camera of your phone or tablet, with Bluetooth on."), detail);
                    break;
                case "connected":
                    dialog.show_waiting (title, _("Continue on your phone."));
                    break;
                case "accounts":
                    show_accounts (dialog, title, detail);
                    break;
                case "credential":
                    response = detail;
                    break;
                case "error":
                    reason = detail;
                    break;
                case "done":
                    resume ();
                    break;
            }
        });
        var pins = dialog.pin_entered.connect ((pin) => external.send_pin (pin));
        var picks = dialog.picked.connect ((index) => {
            dialog.show_waiting (title, _("Continuing…"));
            external.choose (index);
        });
        var dismissals = dialog.dismissed.connect (() => external.cancel ());

        dialog.show_waiting (title, phone ? _("Preparing…") : _("Looking for your security key…"));
        external.start (phone, create, origin, public_key);
        var cancels = cancellable.cancelled.connect (() => external.cancel ());
        if (cancellable.is_cancelled ()) {
            external.cancel ();
        }
        yield;
        external.disconnect (events);
        dialog.disconnect (pins);
        dialog.disconnect (picks);
        dialog.disconnect (dismissals);
        cancellable.disconnect (cancels);

        if (response != null && !cancellable.is_cancelled ()) {
            return response;
        }
        switch (reason) {
            case null:
                throw new Passkeys.Error.NOT_ALLOWED ("Cancelled");
            case "security":
                throw new Passkeys.Error.SECURITY ("The page may not ask for this site");
            case "type":
                throw new Passkeys.Error.TYPE ("The options are not WebAuthn options");
        }
        yield tell (dialog, title, explanation (reason), cancellable);
        if (reason == "excluded") {
            throw new Passkeys.Error.INVALID_STATE ("It already has a passkey for this account");
        }
        if (reason == "not-supported") {
            throw new Passkeys.Error.NOT_SUPPORTED ("It cannot make the passkey the site asks for");
        }
        throw new Passkeys.Error.NOT_ALLOWED (reason);
    }

    private static void show_accounts (Dialog dialog, string title, string json) {
        var choices = new GenericArray<Choice> ();
        var parser = new Json.Parser ();
        try {
            parser.load_from_data (json);
            foreach (var node in parser.get_root ().get_array ().get_elements ()) {
                var account = node.get_object ();
                var name = account.get_string_member ("name");
                var display = account.get_string_member ("displayName");
                choices.add (new Choice (display != "" ? display : name, name, "avatar-default"));
            }
        } catch (GLib.Error e) {
            warning ("The accounts could not be read: %s", e.message);
        }
        dialog.show_choices (title, _("Choose an account."), choices);
    }

    private static string explanation (string reason) {
        switch (reason) {
            case "excluded":
                return _("This already has a passkey for this account.");
            case "no-credentials":
                return _("There is no passkey for this site on it.");
            case "pin-blocked":
                return _("The PIN was wrong too many times. Unplug the key and try again, or reset it.");
            case "no-bluetooth":
                return _("Turn on Bluetooth to use a phone.");
            case "not-supported":
                return _("It cannot make the kind of passkey this site asks for.");
            case "denied":
                return _("The request was refused on it.");
            case "timeout":
                return _("It took too long. Try again from the site.");
            default:
                return _("Something went wrong. Try again from the site.");
        }
    }
}
