/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * pam_oculus_pin: lets the PIN stand in for the password at the login screen and lock screen.
 *
 * For local screens only: never add it to a service that remote sign-ins use. It goes first in the auth stack, as
 *
 *     auth [success=ignore ignore=ignore default=die] pam_oculus_pin.so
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

#include <security/pam_ext.h>
#include <security/pam_modules.h>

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
    (void) argc;
    (void) argv;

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
