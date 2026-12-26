/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

// A registration or sign-in on a security key or phone, run by webauthn/ on a thread of its own
public class Passkeys.External : Object {
    // What webauthn/oculus-webauthn.h lists, told on the main loop. "done" comes last.
    public signal void event (string kind, string detail);

    private OculusWebauthn.Ceremony? ceremony = null;
    // Held until "done", since the thread reports here until then
    private External? running = null;

    public virtual void start (bool phone, bool create, string origin, string json) {
        running = this;
        ceremony = new OculusWebauthn.Ceremony (phone, create, origin, json, report);
    }

    private void report (string kind, string detail) {
        var held_kind = kind.dup ();
        var held_detail = detail.dup ();
        Idle.add (() => {
            event (held_kind, held_detail);
            if (held_kind == "done") {
                ceremony = null;
                running = null;
            }
            return Source.REMOVE;
        });
    }

    public virtual void send_pin (string pin) {
        if (ceremony != null) {
            ceremony.send_pin (pin);
        }
    }

    public virtual void choose (uint index) {
        if (ceremony != null) {
            ceremony.choose (index);
        }
    }

    public virtual void cancel () {
        if (ceremony != null) {
            ceremony.cancel ();
        }
    }
}
