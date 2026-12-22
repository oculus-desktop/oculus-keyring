/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * pam_oculus_pin: lets the PIN stand in for the password at the login screen and lock screen.
 *
 * For local screens only: never add it to a service that remote sign-ins use. It goes first in the auth stack, as
 *
 *     auth [success=ignore ignore=ignore default=die] pam_oculus_pin.so
 *
 * A service that remote callers can also reach (polkit-1: pkttyagent over SSH, or an RDP client in the graphical session)
 * adds the argument local-only. The PIN is then only taken when the process that asked for authentication, the parent
 * of the setuid helper, belongs to a local graphical logind session, and the compositor has not said that a remote
 * desktop client is connected (it creates $XDG_RUNTIME_DIR/oculus-remote-client). Otherwise the module does nothing,
 * so whatever was typed is an ordinary, and wrong, password.
 *
 * The answer to the prompt is sent to oculus-pin (see helper/src/bin/oculus-pin.rs). A PIN comes back as the password,
 * which replaces it as PAM_AUTHTOK for the modules that follow. Anything else is left alone. The module only ever returns
 * PAM_IGNORE, or PAM_AUTH_ERR for a PIN that was refused.
 */

#include <errno.h>
#include <pwd.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include <stdio.h>
#include <stdlib.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <systemd/sd-login.h>

#define SOCKET_PATH "/run/oculus-pin.sock"
#define BUFFER_SIZE 4096

/* Sends verb, user and, if given, input. Returns the length of the reply, which is NUL terminated, or -1. */
static ssize_t
request (const char *verb, const char *user, const char *input, char *reply)
{
    char message[BUFFER_SIZE];
    size_t length = 0;
    const char *fields[] = { verb, user, input };

    for (int i = 0; i < 3 && fields[i] != NULL; i++) {
        size_t size = strlen (fields[i]);
        if (length + size + 1 >= sizeof message) {
            explicit_bzero (message, sizeof message);
            return -1;
        }

        if (i > 0) {
            message[length++] = '\0';
        }

        memcpy (message + length, fields[i], size);
        length += size;
    }

    ssize_t result = -1;
    struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = SOCKET_PATH };
    struct timeval timeout = { .tv_sec = 30 };
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        goto out;
    }

    setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    if (connect (fd, (struct sockaddr *) &address, sizeof address) != 0
        || send (fd, message, length, MSG_NOSIGNAL) != (ssize_t) length
        || shutdown (fd, SHUT_WR) != 0) {
        goto out;
    }

    size_t received = 0;
    while (received < BUFFER_SIZE - 1) {
        ssize_t count = read (fd, reply + received, BUFFER_SIZE - 1 - received);
        if (count < 0 && errno == EINTR) {
            continue;
        }

        if (count < 0) {
            goto out;
        }

        if (count == 0) {
            break;
        }

        received += count;
    }

    reply[received] = '\0';
    result = received;

out:
    if (fd >= 0) {
        close (fd);
    }

    explicit_bzero (message, sizeof message);
    return result;
}

/* For local-only: is whoever asked for this authentication sitting at this computer? */
static int
caller_is_local (void)
{
    char path[64];
    char *session = NULL;
    char *type = NULL;
    int local = 0;

    /* The compositor marks the session while a remote desktop client is connected */
    snprintf (path, sizeof path, "/run/user/%u/oculus-remote-client", (unsigned) getuid ());
    if (access (path, F_OK) == 0 || errno != ENOENT) {
        /* Not being able to tell is as good as a remote client: the password still works */
        return 0;
    }

    /* The helper is run by the agent, which belongs to the session that is asking */
    if (sd_pid_get_session (getppid (), &session) < 0) {
        return 0;
    }

    if (sd_session_is_remote (session) == 0 && sd_session_get_type (session, &type) >= 0
        && type != NULL && (strcmp (type, "wayland") == 0 || strcmp (type, "x11") == 0)) {
        local = 1;
    }

    free (session);
    free (type);
    return local;
}

int
pam_sm_authenticate (pam_handle_t *handle, int flags, int argc, const char **argv)
{
    const char *user = NULL;
    const void *remote_host = NULL;
    const char *input = NULL;
    const char *refusal = NULL;
    char reply[BUFFER_SIZE];
    int result = PAM_IGNORE;

    (void) flags;

    for (int i = 0; i < argc; i++) {
        if (strcmp (argv[i], "local-only") == 0 && !caller_is_local ()) {
            return PAM_IGNORE;
        }
    }

    if (pam_get_item (handle, PAM_RHOST, &remote_host) == PAM_SUCCESS
        && remote_host != NULL && *(const char *) remote_host != '\0') {
        return PAM_IGNORE;
    }

    if (pam_get_user (handle, &user, NULL) != PAM_SUCCESS || user == NULL) {
        return PAM_IGNORE;
    }

    /* Without a PIN, leave the conversation to the modules that follow. */
    ssize_t length = request ("status", user, NULL, reply);
    /* An out of date PIN is still handled, to say why it no longer works. */
    if (!((length == sizeof "ok\0yes\0yes" - 1 && memcmp (reply, "ok\0yes\0yes", length) == 0)
          || (length == sizeof "ok\0yes\0stale" - 1 && memcmp (reply, "ok\0yes\0stale", length) == 0))) {
        return PAM_IGNORE;
    }

    if (pam_get_authtok (handle, PAM_AUTHTOK, &input, "Password or PIN: ") != PAM_SUCCESS || input == NULL) {
        return PAM_IGNORE;
    }

    length = request ("unlock", user, input, reply);
    if (length < 0) {
        pam_syslog (handle, LOG_WARNING, "cannot reach oculus-pin");
    } else if (strcmp (reply, "unlocked") == 0 && (size_t) length > strlen (reply) + 1) {
        if (pam_set_item (handle, PAM_AUTHTOK, reply + strlen (reply) + 1) != PAM_SUCCESS) {
            result = PAM_AUTH_ERR;
        }
    } else if (strcmp (reply, "wrong") == 0) {
        refusal = "Wrong PIN";
    } else if (strcmp (reply, "blocked") == 0) {
        refusal = "Too many wrong PINs. Use your password.";
    } else if (strcmp (reply, "stale") == 0) {
        refusal = "Your password has changed. Sign in with it, then set up your PIN again.";
    } else if (strcmp (reply, "unusable") == 0) {
        refusal = "Your PIN no longer works on this computer. Sign in with your password, then set it up again.";
    }

    if (refusal != NULL) {
        pam_error (handle, "%s", refusal);
        result = PAM_AUTH_ERR;
    }

    explicit_bzero (reply, sizeof reply);
    return result;
}

int
pam_sm_setcred (pam_handle_t *handle, int flags, int argc, const char **argv)
{
    (void) handle;
    (void) flags;
    (void) argc;
    (void) argv;
    return PAM_IGNORE;
}
