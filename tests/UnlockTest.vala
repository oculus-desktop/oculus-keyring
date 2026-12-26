// The unlock prompt against a stand-in for the `oculus-keyring hold` socket and a stand-in systemctl

private Keyring.UnlockApp app;
private string run_dir;
private string systemctl_log;
private string[] requests;
private string reply;

private bool on_client (SocketConnection connection, Object? source) {
    try {
        var request = new StringBuilder ();
        var buffer = new uint8[256];
        ssize_t length;
        while ((length = connection.input_stream.read (buffer)) > 0) {
            request.append_len ((string) buffer, length);
        }
        requests += request.str;
        connection.output_stream.write_all (reply.data, null);
        connection.close ();
    } catch (Error e) {
        error ("%s", e.message);
    }
    return true;
}

// Each case starts with nothing asked for or restarted, and no prompt open
private void set_up (void* fixture) {
    requests = {};
    reply = "ok";
    FileUtils.unlink (systemctl_log);
    FileUtils.unlink (Path.build_filename (run_dir, "state"));
}

private void tear_down (void* fixture) {
    foreach (var window in app.get_windows ().copy ()) {
        window.destroy ();
    }
    var sock = Path.build_filename (run_dir, "sock");
    if (FileUtils.test (sock + ".away", FileTest.EXISTS)) {
        FileUtils.rename (sock + ".away", sock);
    }
}

private Keyring.UnlockApp start (string state) {
    requests = {};
    FileUtils.unlink (systemctl_log);
    try {
        FileUtils.set_contents (Path.build_filename (run_dir, "state"), state);
    } catch (FileError e) {
        error ("%s", e.message);
    }
    app.activate ();
    return app;
}

// Closes the prompt, for the cases that open a second one
private void finish () {
    foreach (var window in app.get_windows ().copy ()) {
        window.destroy ();
    }
}

private Granite.MessageDialog dialog_titled (string title) {
    foreach (var window in Gtk.Window.list_toplevels ()) {
        if (window is Granite.MessageDialog && window.visible && has_text (window, title)) {
            return (Granite.MessageDialog) window;
        }
    }
    assert_not_reached ();
}

private bool restarted () {
    string log = "";
    try {
        FileUtils.get_contents (systemctl_log, out log);
    } catch (FileError e) {
        return false;
    }
    return log == "--user restart oo7-daemon.service\n";
}

private void previous_password_unlocks () {
    start ("mismatch\n");
    var dialog = dialog_titled ("Enter your previous password");
    var entry = (Gtk.PasswordEntry) all (dialog, typeof (Gtk.PasswordEntry))[0];
    var unlock = button_labelled (dialog, "Unlock");
    assert_false (unlock.sensitive);
    entry.text = "old one";
    assert_true (unlock.sensitive);

    reply = "wrong";
    dialog.response (Gtk.ResponseType.ACCEPT);
    wait_for (() => has_text (dialog, "That password didn’t unlock your saved passwords. Try again."));
    assert_cmpstr (requests[0], EQ, "unlock\nold one");
    assert_false (restarted ());

    reply = "broken";
    dialog.response (Gtk.ResponseType.ACCEPT);
    wait_for (() => has_text (dialog, "Couldn’t unlock. Log out and back in to try again."));

    reply = "ok";
    dialog.response (Gtk.ResponseType.ACCEPT);
    wait_for (() => restarted () && !dialog.visible);
}

private void forgotten_password_starts_over_only_when_confirmed () {
    start ("mismatch");
    var dialog = dialog_titled ("Enter your previous password");
    dialog.response (Gtk.ResponseType.REJECT);
    dialog_titled ("Start a new keyring?").response (Gtk.ResponseType.CANCEL);
    assert_cmpint (requests.length, EQ, 0);

    dialog.response (Gtk.ResponseType.REJECT);
    dialog_titled ("Start a new keyring?").response (Gtk.ResponseType.ACCEPT);
    wait_for (() => restarted ());
    assert_cmpstr (requests[0], EQ, "reset\n");
}

private void not_now_dismisses () {
    start ("mismatch");
    dialog_titled ("Enter your previous password").response (Gtk.ResponseType.CANCEL);
    wait_for (() => requests.length == 1 && app.get_windows ().length () == 0);
    assert_cmpstr (requests[0], EQ, "dismiss\n");
    assert_false (restarted ());
}

private void unreadable_keyring_offers_a_new_one () {
    start ("unreadable\n");
    var title = "Your saved passwords can’t be opened on this computer";
    dialog_titled (title).response (Gtk.ResponseType.ACCEPT);
    wait_for (() => restarted ());
    assert_cmpstr (requests[0], EQ, "reset\n");
    finish ();

    start ("unreadable");
    dialog_titled (title).response (Gtk.ResponseType.CANCEL);
    wait_for (() => requests.length == 1 && app.get_windows ().length () == 0);
    assert_cmpstr (requests[0], EQ, "dismiss\n");
}

private void nothing_to_ask_without_a_socket () {
    var sock = Path.build_filename (run_dir, "sock");
    FileUtils.rename (sock, sock + ".away");
    start ("mismatch");
    assert_cmpuint (app.get_windows ().length (), EQ, 0);
}

public static int main (string[] args) {
    if (!start_display_and_bus ()) {
        return 77;
    }
    try {
        run_dir = DirUtils.make_tmp ("keyring-test-XXXXXX");
        reply = "ok";
        systemctl_log = Path.build_filename (run_dir, "systemctl.log");
        var systemctl = Path.build_filename (run_dir, "systemctl");
        FileUtils.set_contents (systemctl, "#!/bin/sh\necho \"$@\" >> '%s'\n".printf (systemctl_log));
        FileUtils.chmod (systemctl, 0700);
        Environment.set_variable ("PATH", run_dir + ":" + Environment.get_variable ("PATH"), true);
        Environment.set_variable ("OCULUS_KEYRING_RUN_DIR", run_dir, true);
    } catch (Error e) {
        error ("%s", e.message);
    }

    Test.init (ref args);
    Log.set_always_fatal (LogLevelFlags.LEVEL_ERROR | LogLevelFlags.LEVEL_CRITICAL);
    Granite.init ();

    app = new Keyring.UnlockApp ();
    app.set_flags (ApplicationFlags.NON_UNIQUE);
    try {
        app.register ();
    } catch (Error e) {
        error ("%s", e.message);
    }

    var socket = new ThreadedSocketService (2);
    try {
        socket.add_address (
            new UnixSocketAddress (Path.build_filename (run_dir, "sock")), SocketType.STREAM, SocketProtocol.DEFAULT,
            null, null
        );
    } catch (Error e) {
        error ("%s", e.message);
    }
    socket.run.connect (on_client);
    socket.start ();

    var suite = new TestSuite ("unlock");
    suite.add (new TestCase ("previous-password", set_up, (fixture) => previous_password_unlocks (), tear_down));
    suite.add (new TestCase ("forgotten", set_up,
        (fixture) => forgotten_password_starts_over_only_when_confirmed (), tear_down));
    suite.add (new TestCase ("not-now", set_up, (fixture) => not_now_dismisses (), tear_down));
    suite.add (new TestCase ("unreadable", set_up,
        (fixture) => unreadable_keyring_offers_a_new_one (), tear_down));
    suite.add (new TestCase ("no-socket", set_up, (fixture) => nothing_to_ask_without_a_socket (), tear_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    var result = Test.run ();
    FileUtils.unlink (systemctl_log);
    foreach (var name in new string[] { "sock", "state", "systemctl" }) {
        FileUtils.unlink (Path.build_filename (run_dir, name));
    }
    DirUtils.remove (run_dir);
    test_bus.stop ();
    return result;
}
