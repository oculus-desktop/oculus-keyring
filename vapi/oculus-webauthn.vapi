// webauthn/oculus-webauthn.h
[CCode (cheader_filename = "oculus-webauthn.h")]
namespace OculusWebauthn {
    [CCode (cname = "oculus_webauthn_callback", has_target = true)]
    public delegate void Event (string kind, string detail);

    [Compact]
    [CCode (cname = "oculus_webauthn_ceremony", free_function = "oculus_webauthn_free")]
    public class Ceremony {
        // The event is not held: its owner outlives the "done" event
        [CCode (cname = "oculus_webauthn_new")]
        public Ceremony (bool phone, bool create, string origin, string json, Event event);
        [CCode (cname = "oculus_webauthn_send_pin")]
        public void send_pin (string pin);
        [CCode (cname = "oculus_webauthn_choose")]
        public void choose (uint index);
        [CCode (cname = "oculus_webauthn_cancel")]
        public void cancel ();
    }

    [CCode (cname = "oculus_webauthn_has_bluetooth")]
    public bool has_bluetooth ();
}
