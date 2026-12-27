// The passkey service: against a stand-in Secret Service and TPM helper on a private bus, with the test as the portal

const string CHALLENGE = "Y2hhbGxlbmdl";
const string ORIGIN = "https://login.example.com";

// The TPM helper's socket: answers as told
class FakeHelper : Object {
    public string path;
    public string[] requests = {};
    // The answer to each verb; "wait" never answers
    public HashTable<string, string> answers = new HashTable<string, string> (str_hash, str_equal);
    public uint waiting = 0;
    public uint closed = 0;
    private SocketService service = new SocketService ();

    public FakeHelper (string folder) throws Error {
        path = Path.build_filename (folder, "helper.sock");
        service.add_address (
            new UnixSocketAddress (path), SocketType.STREAM, SocketProtocol.DEFAULT, null, null
        );
        service.incoming.connect ((connection) => {
            answer.begin (connection);
            return true;
        });
        reset ();
    }

    public void reset () {
        requests = {};
        // A SubjectPublicKeyInfo's 26 bytes, then an uncompressed point
        var der = new StringBuilder ();
        for (int i = 0; i < 26; i++) {
            der.append ("30");
        }
        der.append ("04");
        for (int i = 0; i < 64; i++) {
            der.append_printf ("%02x", i);
        }
        answers["create"] = "ok\n0011\n2233\n" + der.str;
        answers["sign"] = "ok\n30440220";
        answers["status"] = "ok\nyes";
    }

    private async void answer (SocketConnection connection) {
        try {
            var request = new StringBuilder ();
            while (true) {
                var chunk = yield connection.input_stream.read_bytes_async (4096);
                if (chunk.get_size () == 0) {
                    break;
                }
                var data = chunk.get_data ();
                foreach (var byte in data) {
                    request.append_c (byte == 0 ? '\n' : (char) byte);
                }
            }
            requests += request.str;
            var reply = answers[request.str.split ("\n")[0]];
            if (reply == "wait") {
                waiting++;
                // Hung up once the other end is gone, not when it only finished writing
                while ((connection.socket.condition_check (IOCondition.HUP) & IOCondition.HUP) == 0) {
                    Timeout.add (10, answer.callback);
                    yield;
                }
                closed++;
                return;
            }
            var bytes = new ByteArray ();
            foreach (var byte in reply.data) {
                bytes.append ({ byte == '\n' ? 0 : byte });
            }
            yield connection.output_stream.write_all_async (bytes.data, Priority.DEFAULT, null, null);
            yield connection.close_async ();
        } catch (Error e) {
            error ("%s", e.message);
        }
    }
}

// Takes this computer, the first of what is offered: DialogTest has the dialogs themselves
private class LocalFlow : Passkeys.Flow {
    public LocalFlow (Passkeys.Authenticator authenticator) {
        Object (authenticator: authenticator);
    }

    protected override Passkeys.Dialog create_dialog (string parent_window) throws Error {
        var dialog = base.create_dialog (parent_window);
        Idle.add (() => {
            dialog.picked (0);
            return Source.REMOVE;
        });
        return dialog;
    }
}

private FakeService secrets;
FakeCollection login;
FakeHelper helper;
Passkeys.Authenticator authenticator;
DBusConnection bus;
DBusConnection portal;
private string passkeys_program;

Json.Object json (string text) {
    try {
        return Json.from_string (text).get_object ();
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private uint8[] decoded (Json.Object object, string name) {
    try {
        return Passkeys.Encoding.from_base64url (object.get_string_member (name));
    } catch (Passkeys.Error e) {
        error ("%s", e.message);
    }
}

string creation_options (string user = "dXNlcjE", string extra = "") {
    return """{"challenge":"%s","rp":{"id":"example.com","name":"Example"},
        "user":{"id":"%s","name":"sam","displayName":"Sam"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}]%s}""".printf (CHALLENGE, user, extra);
}

string request_options (string extra = "") {
    return """{"challenge":"%s","rpId":"example.com"%s}""".printf (CHALLENGE, extra);
}

// Runs an asynchronous call to its end
delegate void Start (AsyncReadyCallback done);

AsyncResult finish (Start start) {
    AsyncResult? result = null;
    start ((object, res) => result = res);
    wait_for (() => result != null);
    return result;
}

private string make (string options, string origin = ORIGIN) throws Error {
    var parsed = Passkeys.Options.for_creation (options);
    var result = finish ((done) => authenticator.register.begin (origin, parsed, null, done));
    return authenticator.register.end (result);
}

private string authenticate (string options) throws Error {
    var parsed = Passkeys.Options.for_request (options);
    var listed = finish ((done) => authenticator.usable.begin ("example.com", parsed, null, done));
    var usable = authenticator.usable.end (listed);
    if (usable.length == 0) {
        throw new Passkeys.Error.NOT_ALLOWED ("No passkey for this site");
    }
    var result = finish ((done) => authenticator.authenticate.begin (ORIGIN, parsed, usable[0], null, done));
    return authenticator.authenticate.end (result);
}

void forget_all () {
    while (login.list.length > 0) {
        login.remove (login.list[0]);
    }
    helper.reset ();
}

// Each case starts with no passkeys kept and a helper that answers as at first
void set_up (void* fixture) {
    forget_all ();
}

void tear_down (void* fixture) {
    var toplevels = Gtk.Window.list_toplevels ();
    foreach (unowned var toplevel in toplevels) {
        ((Gtk.Window) toplevel).destroy ();
    }
    forget_all ();
}

private void encodings () {
    try {
        uint8[] bytes = { 0xfb, 0xff, 0x00, 0x10 };
        assert_cmpstr (Passkeys.Encoding.base64url (bytes), EQ, "-_8AEA");
        assert_cmpuint (Passkeys.Encoding.from_base64url ("-_8AEA==").length, EQ, 4);
        assert_cmpstr (Passkeys.Encoding.base64url ({}), EQ, "");
        assert_cmpstr (Passkeys.Encoding.hex (Passkeys.Encoding.from_hex ("00ff10")), EQ, "00ff10");
        assert_cmpstr (
            Passkeys.Encoding.hex (Passkeys.Encoding.sha256 ("abc".data))[0:16], EQ, "ba7816bf8f01cfea"
        );
    } catch (Passkeys.Error e) {
        error ("%s", e.message);
    }
    try {
        Passkeys.Encoding.from_base64url ("not base64!");
        assert_not_reached ();
    } catch (Passkeys.Error e) {
        assert_true (e is Passkeys.Error.TYPE);
    }
    try {
        Passkeys.Encoding.from_hex ("0g");
        assert_not_reached ();
    } catch (Passkeys.Error e) {
        assert_true (e is Passkeys.Error.UNKNOWN);
    }

    var cbor = new Passkeys.Cbor ();
    cbor.integer (10).integer (500).integer (70000).integer (5000000000).integer (-25).text ("a").data ({ 1 });
    assert_cmpstr (Passkeys.Encoding.hex (cbor.end ()), EQ, "0a1901f41a000111701b000000012a05f2003818616141" + "01");
}

private void error_names () {
    assert_cmpstr (Passkeys.Error.name_of (new Passkeys.Error.SECURITY ("")), EQ, "SecurityError");
    assert_cmpstr (Passkeys.Error.name_of (new Passkeys.Error.NOT_SUPPORTED ("")), EQ, "NotSupportedError");
    assert_cmpstr (Passkeys.Error.name_of (new Passkeys.Error.INVALID_STATE ("")), EQ, "InvalidStateError");
    assert_cmpstr (Passkeys.Error.name_of (new Passkeys.Error.TYPE ("")), EQ, "TypeError");
    assert_cmpstr (Passkeys.Error.name_of (new IOError.CANCELLED ("")), EQ, "NotAllowedError");
    assert_cmpstr (Passkeys.Error.name_of (new IOError.FAILED ("")), EQ, "UnknownError");
}

private void sites () {
    try {
        assert_cmpstr (Passkeys.Origin.site (ORIGIN, null), EQ, "login.example.com");
        assert_cmpstr (Passkeys.Origin.site (ORIGIN, "example.com"), EQ, "example.com");
        assert_cmpstr (Passkeys.Origin.site ("https://example.com:8443", "example.com"), EQ, "example.com");
        assert_cmpstr (Passkeys.Origin.site ("http://localhost:3000", null), EQ, "localhost");
    } catch (Passkeys.Error e) {
        error ("%s", e.message);
    }
    string[,] refused = {
        { "https://example.com", "other.com" },
        { "https://example.com", "login.example.com" },
        { "https://badexample.com", "example.com" },
        { "https://example.com", "com" },
        { "https://someone.github.io", "github.io" },
        { "https://a.co.uk", "co.uk" },
        { "https://a.example.com", ".example.com" },
        { "http://example.com", "example.com" },
        { "https://192.168.1.1", "192.168.1.1" },
        { "https://example.com/path", "example.com" },
        { "https://user@example.com", "example.com" },
        { "https://EXAMPLE.com", "example.com" },
        { "file:///etc", "etc" },
        { "nonsense", "nonsense" },
    };
    for (int i = 0; i < refused.length[0]; i++) {
        try {
            Passkeys.Origin.site (refused[i, 0], refused[i, 1]);
            error ("%s may not ask for %s", refused[i, 0], refused[i, 1]);
        } catch (Passkeys.Error e) {
            assert_true (e is Passkeys.Error.SECURITY);
        }
    }
}

private void options_are_checked () {
    string[] bad = {
        "nonsense", "[1]", "{}", """{"challenge":5}""", """{"challenge":"abc"}""",
        """{"challenge":"abc","rp":{},"user":{"id":"dQ"}}""",
        """{"challenge":"abc","rp":{},"user":{"id":"%s","name":"a"}}""".printf (string.nfill (100, 'a')),
        """{"challenge":"abc","rp":{},"user":{"id":"dQ","name":"a"},"excludeCredentials":[1]}""",
    };
    foreach (var text in bad) {
        try {
            Passkeys.Options.for_creation (text);
            error ("accepted %s", text);
        } catch (Passkeys.Error e) {
            assert_true (e is Passkeys.Error.TYPE);
        }
    }
    try {
        var other = Passkeys.Options.for_creation (creation_options ().replace ("\"alg\":-7", "\"alg\":-257"));
        assert_false (other.es256);
        var roaming = Passkeys.Options.for_creation (
            creation_options ("dQ", ""","authenticatorSelection":{"authenticatorAttachment":"cross-platform"}""")
        );
        assert_cmpstr (roaming.attachment, EQ, "cross-platform");
        var descriptors = Passkeys.Options.for_request (request_options (
            ""","allowCredentials":[{"id":"aGVyZQ","transports":["internal"]},{"id":"dXNi","transports":["usb"]},
                {"id":"YW55"}]"""
        ));
        assert_cmpuint (descriptors.credentials.length, EQ, 3);
        assert_cmpuint (descriptors.portable.length, EQ, 2);
    } catch (Passkeys.Error e) {
        error ("%s", e.message);
    }
    try {
        var options = Passkeys.Options.for_creation (creation_options (
            "dQ", ""","extensions":{"credProps":true},"excludeCredentials":[{"id":"aWQ="}]"""
        ));
        assert_true (options.wants_credential_properties);
        assert_cmpstr (options.credentials[0], EQ, "aWQ");
    } catch (Passkeys.Error e) {
        error ("%s", e.message);
    }
}

private void a_passkey_is_made_and_used () {
    try {
        var made = json (make (creation_options ("dXNlcjE", ""","extensions":{"credProps":true}""")));
        assert_cmpstr (made.get_string_member ("type"), EQ, "public-key");
        assert_cmpstr (made.get_string_member ("authenticatorAttachment"), EQ, "platform");
        assert_true (made.get_object_member ("clientExtensionResults").get_object_member ("credProps").get_boolean_member ("rk"));
        var response = made.get_object_member ("response");
        var client = decoded (response, "clientDataJSON");
        assert_cmpstr (
            "%.*s".printf (client.length, (string) client), EQ,
            """{"type":"webauthn.create","challenge":"%s","origin":"%s","crossOrigin":false}""".printf (CHALLENGE, ORIGIN)
        );
        var data = decoded (response, "authenticatorData");
        assert_cmpmem (data[0:32], Passkeys.Encoding.sha256 ("example.com".data));
        // Present, verified, with the credential; counter 0; no AAGUID; a 32 byte id
        assert_cmpstr (Passkeys.Encoding.hex (data[32:55]), EQ, "45000000000000000000000000000000000000000000" + "20");
        assert_cmpstr (Passkeys.Encoding.base64url (data[55:87]), EQ, made.get_string_member ("id"));
        // The public key, as COSE
        assert_cmpstr (Passkeys.Encoding.hex (data[87:97]), EQ, "a5010203262001215820");
        assert_cmpuint (data.length, EQ, 87 + 10 + 32 + 3 + 32);
        assert_cmpuint (decoded (response, "publicKey").length, EQ, 91);
        assert_cmpstr (Passkeys.Encoding.hex (decoded (response, "attestationObject")[0:10]), EQ, "a363666d74646e6f6e65");

        assert_cmpuint (login.list.length, EQ, 1);
        assert_cmpstr (login.list[0].label, EQ, "Passkey for example.com (sam)");
        assert_cmpstr (login.list[0].table["rp-id"], EQ, "example.com");
        assert_cmpstr (login.list[0].table["xdg:schema"], EQ, Passkeys.Passkey.SCHEMA);

        var used = json (authenticate (request_options ()));
        assert_cmpstr (used.get_string_member ("id"), EQ, made.get_string_member ("id"));
        var assertion = used.get_object_member ("response");
        assert_cmpstr (assertion.get_string_member ("userHandle"), EQ, "dXNlcjE");
        assert_cmpstr (Passkeys.Encoding.hex (decoded (assertion, "signature")), EQ, "30440220");
        assert_cmpstr (Passkeys.Encoding.hex (decoded (assertion, "authenticatorData")[32:37]), EQ, "0500000000");

        // What the helper was asked to sign
        var signed = new ByteArray ();
        signed.append (decoded (assertion, "authenticatorData"));
        signed.append (Passkeys.Encoding.sha256 (decoded (assertion, "clientDataJSON")));
        var request = helper.requests[helper.requests.length - 1];
        assert_cmpstr (request, EQ,
            "sign\nexample.com\n0011\n2233\n" + Passkeys.Encoding.hex (Passkeys.Encoding.sha256 (signed.data)));
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private void one_passkey_per_account () {
    try {
        var first = json (make (creation_options ())).get_string_member ("id");
        var other = json (make (creation_options ("dXNlcjI"))).get_string_member ("id");
        var second = json (make (creation_options ())).get_string_member ("id");
        assert_cmpuint (login.list.length, EQ, 2);
        assert_cmpstr (first, NE, second);

        // The page narrows the choice
        var picked = authenticate (request_options (""","allowCredentials":[{"id":"%s"}]""".printf (other)));
        assert_cmpstr (json (picked).get_string_member ("id"), EQ, other);
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private void refusals () {
    try {
        authenticate (request_options ());
        assert_not_reached ();
    } catch (Error e) {
        assert_true (e is Passkeys.Error.NOT_ALLOWED);
    }
    try {
        var id = json (make (creation_options ())).get_string_member ("id");
        make (creation_options ("dXNlcjE", ""","excludeCredentials":[{"id":"%s"}]""".printf (id)));
        assert_not_reached ();
    } catch (Error e) {
        assert_true (e is Passkeys.Error.INVALID_STATE);
    }
    assert_cmpuint (login.list.length, EQ, 1);

    string[,] answers = {
        { "denied", "NotAllowedError" }, { "unusable", "NotAllowedError" }, { "unavailable", "NotSupportedError" },
        { "error", "UnknownError" }, { "ok", "UnknownError" }, { "ok\n00\n00\n00", "UnknownError" },
    };
    for (int i = 0; i < answers.length[0]; i++) {
        helper.answers["create"] = answers[i, 0];
        helper.answers["sign"] = answers[i, 0];
        try {
            make (creation_options ("b3RoZXI"));
            assert_not_reached ();
        } catch (Error e) {
            assert_cmpstr (Passkeys.Error.name_of (e), EQ, answers[i, 1]);
        }
    }
    helper.answers["sign"] = "ok\n00\n00";
    try {
        authenticate (request_options ());
        assert_not_reached ();
    } catch (Error e) {
        assert_true (e is Passkeys.Error.UNKNOWN);
    }
    // Nothing is kept of what failed
    assert_cmpuint (login.list.length, EQ, 1);
}

// A call as the portal makes it
private Variant portal_call (DBusConnection from, string method, Variant parameters) throws Error {
    var result = finish ((done) => from.call.begin (
        Passkeys.Service.BUS_NAME, Passkeys.Service.OBJECT_PATH,
        "org.freedesktop.handler.portal.experimental.Credential", method, parameters,
        new VariantType ("(ua{sv})"), DBusCallFlags.NONE, -1, null, done
    ));
    return from.call.end (result);
}

private Variant options_variant (string public_key, string handle, bool top_origin = false) {
    var options = new VariantBuilder (VariantType.VARDICT);
    options.add ("{sv}", "public_key", new Variant.string (public_key));
    options.add ("{sv}", "handle", new Variant.object_path (handle));
    if (top_origin) {
        options.add ("{sv}", "top_origin", new Variant.string ("https://other.example"));
    }
    return options.end ();
}

private Variant create_parameters (string app, string type = "publicKey", bool top_origin = false) {
    return new Variant (
        "(sss@a{sv}s)", "", ORIGIN, type, options_variant (creation_options (), "/request/create", top_origin), app
    );
}

private Variant get_parameters (string app, bool top_origin = false) {
    return new Variant (
        "(ss@a{sv}s)", "", ORIGIN, options_variant (request_options (), "/request/get", top_origin), app
    );
}

private void answers (Variant reply, uint code, string key, string? value = null) {
    uint response;
    Variant results;
    reply.get ("(u@a{sv})", out response, out results);
    assert_cmpuint (response, EQ, code);
    var found = results.lookup_value (key, VariantType.STRING);
    assert_nonnull (found);
    if (value != null) {
        assert_cmpstr (found.get_string (), EQ, value);
    }
}

private void the_portal_is_served () {
    const string WEB = "com.oculusdesktop.web";
    try {
        answers (portal_call (portal, "CreateCredential", create_parameters (WEB)), 0, "registration_response_json");
        answers (portal_call (portal, "GetCredential", get_parameters (WEB)), 0, "authentication_response_json");

        answers (portal_call (portal, "CreateCredential", create_parameters (WEB, "password")), 2,
                 "error", "NotSupportedError");
        answers (portal_call (portal, "CreateCredential", create_parameters (WEB, "publicKey", true)), 2,
                 "error", "NotSupportedError");
        answers (portal_call (portal, "GetCredential", get_parameters (WEB, true)), 2, "error", "NotSupportedError");
        var empty = new Variant ("(ss@a{sv}s)", "", ORIGIN, new VariantBuilder (VariantType.VARDICT).end (), WEB);
        answers (portal_call (portal, "GetCredential", empty), 2, "error", "TypeError");

        helper.answers["sign"] = "denied";
        answers (portal_call (portal, "GetCredential", get_parameters (WEB)), 1, "error", "NotAllowedError");
    } catch (Error e) {
        error ("%s", e.message);
    }

    // Only the portal, and only for apps trusted with any site
    DBusConnection[] callers = { bus, portal, portal };
    string[] apps = { WEB, "org.example.App", "" };
    for (int i = 0; i < callers.length; i++) {
        foreach (var method in new string[] { "CreateCredential", "GetCredential" }) {
            var parameters = method == "GetCredential" ? get_parameters (apps[i]) : create_parameters (apps[i]);
            try {
                portal_call (callers[i], method, parameters);
                assert_not_reached ();
            } catch (Error e) {
                assert_true (e is DBusError.ACCESS_DENIED);
            }
        }
    }
}

private void closing_the_request_cancels () {
    try {
        make (creation_options ());
        foreach (var method in new string[] { "GetCredential", "CreateCredential" }) {
            var creating = method == "CreateCredential";
            helper.answers[creating ? "create" : "sign"] = "wait";
            var waiting = helper.waiting;
            var closed = helper.closed;
            var path = creating ? "/request/create" : "/request/get";
            AsyncResult? result = null;
            portal.call.begin (
                Passkeys.Service.BUS_NAME, Passkeys.Service.OBJECT_PATH,
                "org.freedesktop.handler.portal.experimental.Credential", method,
                creating ? create_parameters ("com.oculusdesktop.web") : get_parameters ("com.oculusdesktop.web"),
                null, DBusCallFlags.NONE, -1, null, (object, res) => result = res
            );
            wait_for (() => helper.waiting == waiting + 1);

            // Anyone else's Close is refused
            try {
                var refused = finish ((done) => bus.call.begin (
                    Passkeys.Service.BUS_NAME, path, "org.freedesktop.impl.portal.Request", "Close", null, null,
                    DBusCallFlags.NONE, -1, null, done
                ));
                bus.call.end (refused);
                assert_not_reached ();
            } catch (Error e) {
                assert_true (e is DBusError.ACCESS_DENIED);
            }
            var close = finish ((done) => portal.call.begin (
                Passkeys.Service.BUS_NAME, path, "org.freedesktop.impl.portal.Request", "Close", null, null,
                DBusCallFlags.NONE, -1, null, done
            ));
            portal.call.end (close);
            wait_for (() => result != null);
            answers (portal.call.end (result), 1, "error", "NotAllowedError");
            // The helper saw the connection close, which is what takes the prompt down
            wait_for (() => helper.closed == closed + 1);
            helper.reset ();
        }
    } catch (Error e) {
        error ("%s", e.message);
    }
}

private void the_program_gives_way () {
    try {
        // The name is taken: the program ends
        var process = new Subprocess.newv ({ passkeys_program }, SubprocessFlags.NONE);
        var result = finish ((done) => process.wait_async.begin (null, done));
        process.wait_async.end (result);
        assert_cmpint (process.get_exit_status (), EQ, 1);
    } catch (Error e) {
        error ("%s", e.message);
    }
}

public static int main (string[] args) {
    passkeys_program = args[1];
    if (!start_display_and_bus ()) {
        return 77;
    }
    Test.init (ref args);
    Log.set_always_fatal (LogLevelFlags.LEVEL_ERROR | LogLevelFlags.LEVEL_CRITICAL);
    try {
        bus = Bus.get_sync (BusType.SESSION);
        portal = new DBusConnection.for_address_sync (
            test_bus.get_bus_address (),
            DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        );
        var names = new string[] { "org.freedesktop.secrets", "org.freedesktop.portal.Desktop", Passkeys.Service.BUS_NAME };
        secrets = new FakeService ();
        login = new FakeCollection ("login", "login");
        secrets.list.add (login);
        bus.register_object (SECRETS, secrets);
        bus.register_object (login.path, login);
        bus.register_object (SECRETS + "/aliases/default", login);
        var owners = new DBusConnection[] { bus, portal, bus };
        for (int i = 0; i < names.length; i++) {
            owners[i].call_sync (
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                new Variant ("(su)", names[i], (uint32) 4), null, DBusCallFlags.NONE, -1
            );
        }
        var folder = DirUtils.make_tmp ("passkeys-XXXXXX");
        helper = new FakeHelper (folder);
        authenticator = new Passkeys.Authenticator (new Passkeys.Store (), new Passkeys.Helper (helper.path));
        // The service takes calls from another connection than the portal's, as on a real bus
        var flow = new LocalFlow (authenticator);
        bus.register_object (Passkeys.Service.OBJECT_PATH, new Passkeys.Service (bus, flow));
    } catch (Error e) {
        error ("%s", e.message);
    }

    Test.add_func ("/passkeys/encodings", encodings);
    Test.add_func ("/passkeys/error-names", error_names);
    Test.add_func ("/passkeys/sites", sites);
    Test.add_func ("/passkeys/options", options_are_checked);
    var suite = new TestSuite ("passkeys");
    suite.add (new TestCase ("make-and-use", set_up, (fixture) => a_passkey_is_made_and_used (), tear_down));
    suite.add (new TestCase ("per-account", set_up, (fixture) => one_passkey_per_account (), tear_down));
    suite.add (new TestCase ("refusals", set_up, (fixture) => refusals (), tear_down));
    suite.add (new TestCase ("portal", set_up, (fixture) => the_portal_is_served (), tear_down));
    suite.add (new TestCase ("close", set_up, (fixture) => closing_the_request_cancels (), tear_down));
    add_dialog_tests (suite);
    add_sync_tests (suite);
    TestSuite.get_root ().add_suite ((owned) suite);
    // Nothing to set up
    Test.add_func ("/passkeys/name-taken", the_program_gives_way);
    var result = Test.run ();
    test_bus.stop ();
    FileUtils.unlink (helper.path);
    return result;
}
