// The passkey dialogs, screen by screen: a security key and a phone that do as the test says, and this computer
// against PasskeyTest's stand-ins

private class ScriptedKey : Passkeys.External {
    public bool phone;
    public bool create;
    public string[] pins = {};
    public int chosen = -1;
    public bool cancelled = false;
    public bool started = false;

    public override void start (bool phone, bool create, string origin, string json) {
        this.phone = phone;
        this.create = create;
        started = true;
    }

    public override void send_pin (string pin) {
        pins += pin;
    }

    public override void choose (uint index) {
        chosen = (int) index;
    }

    public override void cancel () {
        cancelled = true;
        Idle.add (() => {
            event ("done", "");
            return Source.REMOVE;
        });
    }

    public void succeed () {
        event ("credential", "{\"id\":\"elsewhere\"}");
        event ("done", "");
    }
}

private class ScriptedFlow : Passkeys.Flow {
    public Passkeys.Dialog? dialog = null;
    public ScriptedKey? key = null;
    public bool bluetooth = true;

    public ScriptedFlow (Passkeys.Authenticator authenticator) {
        Object (authenticator: authenticator);
    }

    protected override Passkeys.Dialog create_dialog (string parent_window) throws Error {
        dialog = base.create_dialog (parent_window);
        return dialog;
    }

    protected override Passkeys.External create_external () {
        key = new ScriptedKey ();
        return key;
    }

    protected override bool has_bluetooth () {
        return bluetooth;
    }
}

// One request on its way, and what came of it
private class Asked {
    public string? response = null;
    public Error? error = null;
    public bool done = false;
    public Cancellable cancellable = new Cancellable ();

    public Asked register (Passkeys.Flow flow, string options, string parent_window = "") {
        flow.register.begin (ORIGIN, options, parent_window, cancellable, (object, result) => {
            try {
                response = flow.register.end (result);
            } catch (Error e) {
                error = e;
            }
            done = true;
        });
        return this;
    }

    public Asked sign_in (Passkeys.Flow flow, string options) {
        flow.sign_in.begin (ORIGIN, options, "wayland:handle", cancellable, (object, result) => {
            try {
                response = flow.sign_in.end (result);
            } catch (Error e) {
                error = e;
            }
            done = true;
        });
        return this;
    }

    public void succeeds () {
        wait_for (() => done);
        if (error != null) {
            Test.message ("%s", error.message);
        }
        assert_nonnull (response);
    }

    public void fails (string name) {
        wait_for (() => done);
        assert_null (response);
        assert_cmpstr (Passkeys.Error.name_of (error), EQ, name);
    }
}

private ScriptedFlow flow () {
    return new ScriptedFlow (authenticator);
}

private void shows (ScriptedFlow flow, string text) {
    wait_for (() => flow.dialog != null && flow.dialog.visible && has_text (flow.dialog, text));
}

private Gtk.ListBox rows (ScriptedFlow flow) {
    wait_for (() => flow.dialog != null && all (flow.dialog, typeof (Gtk.ListBox)).length == 1);
    return (Gtk.ListBox) all (flow.dialog, typeof (Gtk.ListBox))[0];
}

private uint count (Gtk.ListBox list) {
    uint n = 0;
    while (list.get_row_at_index ((int) n) != null) {
        n++;
    }
    return n;
}

private void pick (ScriptedFlow flow, int index) {
    var list = rows (flow);
    list.row_activated (list.get_row_at_index (index));
}

private void press (ScriptedFlow flow, string label) {
    button_labelled (flow.dialog, label).clicked ();
}

private Gtk.PasswordEntry entry (ScriptedFlow flow, int index) {
    return (Gtk.PasswordEntry) all (flow.dialog, typeof (Gtk.PasswordEntry))[index];
}

private const string ROAMING = ""","authenticatorSelection":{"authenticatorAttachment":"cross-platform"}""";
private const string BUILT_IN = ""","authenticatorSelection":{"authenticatorAttachment":"platform"}""";

private void the_place_is_chosen () {
    var one = flow ();
    var asked = new Asked ().register (one, creation_options (), "wayland:handle");
    shows (one, "Create a passkey for example.com");
    assert_cmpuint (count (rows (one)), EQ, 3);
    assert_true (has_text (one.dialog, "This computer"));
    assert_true (has_text (one.dialog, "Security key"));
    assert_true (has_text (one.dialog, "Phone or tablet"));
    pick (one, 0);
    asked.succeeds ();
    assert_cmpuint (login.list.length, EQ, 1);
    assert_null (one.key);

    // A site that wants the computer's own is asked for it at once
    var two = flow ();
    new Asked ().register (two, creation_options ("dXNlcjI", BUILT_IN)).succeeds ();
    assert_null (two.dialog);
}

private void a_security_key_is_followed () {
    var one = flow ();
    one.bluetooth = false;
    var asked = new Asked ().register (one, creation_options ("dXNlcjE", ROAMING));
    wait_for (() => one.key != null && one.key.started);
    assert_false (one.key.phone);
    assert_true (one.key.create);
    shows (one, "Looking for your security key…");

    one.key.event ("insert", "");
    shows (one, "Insert your security key.");
    one.key.event ("select", "");
    shows (one, "Touch the security key you want to use.");
    one.key.event ("touch", "");
    shows (one, "Touch your security key.");

    one.key.event ("pin", "3");
    shows (one, "Enter the PIN of your security key. 3 tries left.");
    var accept = button_labelled (one.dialog, "Continue");
    entry (one, 0).text = "123";
    assert_false (accept.sensitive);
    entry (one, 0).text = "1234";
    assert_true (accept.sensitive);
    accept.clicked ();
    shows (one, "Checking the PIN…");
    one.key.event ("pin", "");
    shows (one, "Enter the PIN of your security key.");

    one.key.event ("pin-not-set", "");
    shows (one, "Your security key needs a PIN. Choose one of at least 4 characters.");
    entry (one, 0).text = "2468";
    entry (one, 1).text = "2469";
    var set = button_labelled (one.dialog, "Set PIN");
    assert_false (set.sensitive);
    entry (one, 1).text = "2468";
    assert_true (set.sensitive);
    set.clicked ();
    assert_cmpstrv (one.key.pins, { "1234", "2468" });

    one.key.succeed ();
    asked.succeeds ();
    assert_cmpstr (asked.response, EQ, "{\"id\":\"elsewhere\"}");
    assert_cmpuint (login.list.length, EQ, 0);
}

private void a_phone_is_followed () {
    var one = flow ();
    var asked = new Asked ().sign_in (one, request_options ());
    shows (one, "Sign in to example.com");
    // Nothing is here, so the key and the phone
    assert_cmpuint (count (rows (one)), EQ, 2);
    pick (one, 1);
    wait_for (() => one.key != null && one.key.started);
    assert_true (one.key.phone);
    assert_false (one.key.create);

    one.key.event ("qr", "FIDO:/13086400838107303667332719012595115747821895775708323189557153075146383351399743589971313508078026948312026786722471666005727649643501784024544726574771401798171307406596245");
    wait_for (() => code_of (one.dialog) != null);
    var texture = code_of (one.dialog);
    assert_cmpint (texture.width, EQ, texture.height);
    assert_cmpint (texture.width, CompareOperator.GT, 100);
    one.key.event ("connected", "");
    shows (one, "Continue on your phone.");

    one.key.event ("accounts", """[{"name":"sam","displayName":"Sam"},{"name":"alex","displayName":""}]""");
    shows (one, "Choose an account.");
    assert_true (has_text (one.dialog, "Sam"));
    pick (one, 1);
    assert_cmpint (one.key.chosen, EQ, 1);
    shows (one, "Continuing…");
    one.key.succeed ();
    asked.succeeds ();
}

// The QR code, among the dialog's icons
private Gdk.Texture? code_of (Gtk.Widget dialog) {
    var images = all (dialog, typeof (Gtk.Image));
    for (var i = 0; i < images.length; i++) {
        var texture = ((Gtk.Image) images[i]).paintable as Gdk.Texture;
        if (texture != null) {
            return texture;
        }
    }
    return null;
}

private void an_unreadable_account_list_is_survived () {
    var one = flow ();
    one.bluetooth = false;
    var asked = new Asked ().sign_in (one, request_options ());
    wait_for (() => one.key != null && one.key.started);
    Test.expect_message (null, LogLevelFlags.LEVEL_WARNING, "*accounts could not be read*");
    one.key.event ("accounts", "nonsense");
    Test.assert_expected_messages ();
    assert_cmpuint (count (rows (one)), EQ, 0);
    press (one, "Cancel");
    assert_true (one.key.cancelled);
    asked.fails ("NotAllowedError");
}

private void failures_are_explained () {
    string[,] reasons = {
        { "excluded", "This already has a passkey for this account.", "InvalidStateError" },
        { "no-credentials", "There is no passkey for this site on it.", "NotAllowedError" },
        { "pin-blocked", "The PIN was wrong too many times. Unplug the key and try again, or reset it.", "NotAllowedError" },
        { "no-bluetooth", "Turn on Bluetooth to use a phone.", "NotAllowedError" },
        { "not-supported", "It cannot make the kind of passkey this site asks for.", "NotSupportedError" },
        { "denied", "The request was refused on it.", "NotAllowedError" },
        { "timeout", "It took too long. Try again from the site.", "NotAllowedError" },
        { "failed", "Something went wrong. Try again from the site.", "NotAllowedError" },
    };
    for (int i = 0; i < reasons.length[0]; i++) {
        var one = flow ();
        one.bluetooth = false;
        var asked = new Asked ().register (one, creation_options ("dQ", ROAMING));
        wait_for (() => one.key != null && one.key.started);
        one.key.event ("error", reasons[i, 0]);
        one.key.event ("done", "");
        shows (one, reasons[i, 1]);
        press (one, "Close");
        asked.fails (reasons[i, 2]);
    }
    // What the page did wrong is told to the page alone
    string[,] silent = { { "security", "SecurityError" }, { "type", "TypeError" } };
    for (int i = 0; i < silent.length[0]; i++) {
        var one = flow ();
        one.bluetooth = false;
        var asked = new Asked ().register (one, creation_options ("dQ", ROAMING));
        wait_for (() => one.key != null && one.key.started);
        one.key.event ("error", silent[i, 0]);
        one.key.event ("done", "");
        asked.fails (silent[i, 1]);
    }
}

private void requests_can_be_given_up () {
    // Dismissed at the choice
    var one = flow ();
    var asked = new Asked ().register (one, creation_options ());
    rows (one);
    one.dialog.close ();
    asked.fails ("NotAllowedError");

    // Closed by the browser, at the choice, with a key, and while reading why it failed
    var two = flow ();
    var second = new Asked ().register (two, creation_options ());
    rows (two);
    second.cancellable.cancel ();
    second.fails ("NotAllowedError");

    var three = flow ();
    three.bluetooth = false;
    var third = new Asked ().register (three, creation_options ("dQ", ROAMING));
    wait_for (() => three.key != null && three.key.started);
    third.cancellable.cancel ();
    third.fails ("NotAllowedError");
    assert_true (three.key.cancelled);

    var four = flow ();
    four.bluetooth = false;
    var fourth = new Asked ().register (four, creation_options ("dQ", ROAMING));
    wait_for (() => four.key != null && four.key.started);
    four.key.event ("error", "failed");
    four.key.event ("done", "");
    shows (four, "Something went wrong. Try again from the site.");
    fourth.cancellable.cancel ();
    fourth.fails ("NotAllowedError");

    // Already closed when it comes to asking
    var five = flow ();
    var fifth = new Asked ();
    fifth.cancellable.cancel ();
    fifth.register (five, creation_options ());
    wait_for (() => fifth.done);
    assert_null (fifth.response);
}

private void accounts_here_are_offered () {
    var one = flow ();
    var first = new Asked ().register (one, creation_options ("dXNlcjE", BUILT_IN));
    first.succeeds ();
    var id = json (first.response).get_string_member ("id");

    // One account, which can be nowhere else: straight to the password
    var two = flow ();
    new Asked ().sign_in (two, request_options (""","allowCredentials":[{"id":"%s"}]""".printf (id))).succeeds ();
    assert_null (two.dialog);

    var second = new Asked ().register (flow (), creation_options ("dXNlcjI", BUILT_IN));
    second.succeeds ();
    var other = json (second.response).get_string_member ("id");
    var three = flow ();
    three.bluetooth = false;
    var asked = new Asked ().sign_in (three, request_options ());
    assert_cmpuint (count (rows (three)), EQ, 3);
    assert_true (has_text (three.dialog, "sam, on this computer"));
    pick (three, 1);
    asked.succeeds ();
    var chosen = json (asked.response).get_string_member ("id");
    assert_true (chosen == id || chosen == other);

    // An account the page will take only from here, when it takes none here
    var four = flow ();
    new Asked ().sign_in (four, request_options (""","allowCredentials":[{"id":"bm90","transports":["internal"]}]"""))
        .fails ("NotAllowedError");
}

private void an_account_is_not_made_twice () {
    var first = new Asked ().register (flow (), creation_options ("dXNlcjE", BUILT_IN));
    first.succeeds ();
    var id = json (first.response).get_string_member ("id");

    var one = flow ();
    var asked = new Asked ().register (
        one, creation_options ("dXNlcjE", BUILT_IN + ""","excludeCredentials":[{"id":"%s"}]""".printf (id))
    );
    shows (one, "This computer already has a passkey for this account on example.com.");
    press (one, "Close");
    asked.fails ("InvalidStateError");

    // And with the choice already open
    var two = flow ();
    var second = new Asked ().register (
        two, creation_options ("dXNlcjE", ""","excludeCredentials":[{"id":"%s"}]""".printf (id))
    );
    pick (two, 0);
    shows (two, "You already have a passkey");
    press (two, "Close");
    second.fails ("InvalidStateError");
}

private void a_computer_without_a_chip_offers_the_rest () {
    helper.answers["status"] = "ok\nno";
    var one = flow ();
    var asked = new Asked ().register (one, creation_options ());
    assert_cmpuint (count (rows (one)), EQ, 2);
    assert_false (has_text (one.dialog, "This computer"));
    press (one, "Cancel");
    asked.fails ("NotAllowedError");

    new Asked ().register (flow (), creation_options ("dQ", BUILT_IN)).fails ("NotSupportedError");
    helper.reset ();

    // No helper at all is the same as none with a chip
    var gone = new Passkeys.Helper ("/nonexistent");
    var result = finish ((done) => gone.available.begin (null, done));
    assert_false (gone.available.end (result));
}

private void the_real_parts_are_joined () {
    // Whatever keys and phones this computer has, a request closed at once ends
    var real = new Passkeys.Flow (authenticator);
    var asked = new Asked ().register (real, creation_options ("dQ", ROAMING));
    var waited = false;
    Timeout.add (500, () => {
        waited = true;
        return Source.REMOVE;
    });
    wait_for (() => waited);
    asked.cancellable.cancel ();
    asked.fails ("NotAllowedError");

    // And the library's own thread reports back to this one
    var external = new Passkeys.External ();
    var kinds = new GenericArray<string> ();
    external.event.connect ((kind, detail) => kinds.add (kind));
    external.start (false, false, "https://evil.test", request_options ());
    external.send_pin ("1234");
    external.choose (0);
    wait_for (() => kinds.length > 0 && kinds[kinds.length - 1] == "done");
    assert_cmpstr (kinds[0], EQ, "error");
    external.cancel ();
}

void add_dialog_tests (TestSuite passkeys) {
    var suite = new TestSuite ("dialogs");
    suite.add (new TestCase ("place", set_up, (fixture) => the_place_is_chosen (), tear_down));
    suite.add (new TestCase ("security-key", set_up, (fixture) => a_security_key_is_followed (), tear_down));
    suite.add (new TestCase ("phone", set_up, (fixture) => a_phone_is_followed (), tear_down));
    suite.add (new TestCase ("unreadable-accounts", set_up,
        (fixture) => an_unreadable_account_list_is_survived (), tear_down));
    suite.add (new TestCase ("failures", set_up, (fixture) => failures_are_explained (), tear_down));
    suite.add (new TestCase ("given-up", set_up, (fixture) => requests_can_be_given_up (), tear_down));
    suite.add (new TestCase ("accounts-here", set_up, (fixture) => accounts_here_are_offered (), tear_down));
    suite.add (new TestCase ("excluded", set_up, (fixture) => an_account_is_not_made_twice (), tear_down));
    suite.add (new TestCase ("no-chip", set_up,
        (fixture) => a_computer_without_a_chip_offers_the_rest (), tear_down));
    suite.add (new TestCase ("real-parts", set_up, (fixture) => the_real_parts_are_joined (), tear_down));
    passkeys.add_suite ((owned) suite);
}
