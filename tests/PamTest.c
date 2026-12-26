/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Tests of pam_oculus_pin. The module's source is included with its paths made relative, and each test runs in its own
 * temporary directory. logind and PAM are the fakes below; sockets, processes and files are real.
 */

#define SOCKET_PATH "pin.sock"
#define RUNTIME_ROOT "run"
#define AGENT_PATH "agent"

#include "../pam/pam_oculus_pin.c"

#include <gio/gio.h>
#include <glib/gstdio.h>

/* What logind says; NULL means it knows nothing */
static struct {
    const char *session;
    const char *unit;
    uid_t owner;
    const char *display;
    int remote;
    const char *type;
    /* The process that was asked about */
    pid_t asked;
} logind;

static int
answer (const char *value, char **result)
{
    if (value == NULL) {
        return -ENODATA;
    }

    *result = strdup (value);
    return 0;
}

int
__wrap_sd_pid_get_session (pid_t pid, char **session)
{
    logind.asked = pid;
    return answer (logind.session, session);
}

int
__wrap_sd_pid_get_user_unit (pid_t pid, char **unit)
{
    (void) pid;
    return answer (logind.unit, unit);
}

int
__wrap_sd_pid_get_owner_uid (pid_t pid, uid_t *uid)
{
    (void) pid;
    *uid = logind.owner;
    return 0;
}

int
__wrap_sd_uid_get_display (uid_t uid, char **session)
{
    (void) uid;
    return answer (logind.display, session);
}

int
__wrap_sd_session_is_remote (const char *session)
{
    (void) session;
    return logind.remote;
}

int
__wrap_sd_session_get_type (const char *session, char **type)
{
    (void) session;
    return answer (logind.type, type);
}

/* What PAM knows, and what the module told it */
static struct {
    const char *user;
    const char *remote_host;
    const char *typed;
    char *authtok;
    char *error;
    int set_item_result;
} pam;

int
pam_get_item (const pam_handle_t *handle, int type, const void **item)
{
    (void) handle;
    g_assert_cmpint (type, ==, PAM_RHOST);
    *item = pam.remote_host;
    return PAM_SUCCESS;
}

int
pam_get_user (pam_handle_t *handle, const char **user, const char *prompt)
{
    (void) handle;
    (void) prompt;
    *user = pam.user;
    return PAM_SUCCESS;
}

int
pam_get_authtok (pam_handle_t *handle, int item, const char **authtok, const char *prompt)
{
    (void) handle;
    (void) item;
    (void) prompt;
    *authtok = pam.typed;
    return PAM_SUCCESS;
}

int
pam_set_item (pam_handle_t *handle, int type, const void *item)
{
    (void) handle;
    g_assert_cmpint (type, ==, PAM_AUTHTOK);
    g_set_str (&pam.authtok, item);
    return pam.set_item_result;
}

int
pam_prompt (pam_handle_t *handle, int style, char **response, const char *format, ...)
{
    (void) handle;
    (void) style;
    (void) response;
    va_list arguments;
    va_start (arguments, format);
    g_free (pam.error);
    pam.error = g_strdup_vprintf (format, arguments);
    va_end (arguments);
    return PAM_SUCCESS;
}

void
pam_syslog (const pam_handle_t *handle, int priority, const char *format, ...)
{
    (void) handle;
    (void) priority;
    (void) format;
}

typedef struct {
    char *directory;
    char *previous;
    char *runtime;
    char *marker;
    /* The fake oculus-pin */
    GSocket *server;
    GThread *thread;
    GCancellable *stop;
    const char *status;
    const char *unlock;
    gsize unlock_length;
    char *received;
} Fixture;

static gpointer
serve (gpointer data)
{
    Fixture *f = data;
    GSocket *connection;

    while ((connection = g_socket_accept (f->server, f->stop, NULL)) != NULL) {
        char request[BUFFER_SIZE] = { 0 };
        gssize length = 0, count;
        while ((count = g_socket_receive (connection, request + length, sizeof request - 1 - length, NULL, NULL)) > 0) {
            length += count;
        }

        if (strcmp (request, "status") == 0) {
            const char *user = request + strlen (request) + 1;
            g_assert_cmpstr (user, ==, "someone");
            gsize size = strcmp (f->status, "stale") == 0 ? sizeof "ok\0yes\0stale" - 1 : sizeof "ok\0yes\0yes" - 1;
            const char *reply = strcmp (f->status, "stale") == 0 ? "ok\0yes\0stale"
                                : strcmp (f->status, "yes") == 0 ? "ok\0yes\0yes" : "ok\0yes\0no\0";
            g_socket_send (connection, reply, size, NULL, NULL);
        } else {
            g_free (f->received);
            const char *input = request + strlen (request) + 1;
            f->received = g_strdup (input + strlen (input) + 1);
            g_socket_send (connection, f->unlock, f->unlock_length, NULL, NULL);
        }

        g_socket_close (connection, NULL);
        g_object_unref (connection);
    }

    return NULL;
}

static GSocket *
listen_on (const char *path)
{
    GError *error = NULL;
    GSocket *socket = g_socket_new (G_SOCKET_FAMILY_UNIX, G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_DEFAULT, &error);
    g_assert_no_error (error);
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    g_strlcpy (address.sun_path, path, sizeof address.sun_path);
    g_assert_cmpint (bind (g_socket_get_fd (socket), (struct sockaddr *) &address, sizeof address), ==, 0);
    g_socket_listen (socket, &error);
    g_assert_no_error (error);
    return socket;
}

static void
set_up (Fixture *f, gconstpointer data)
{
    (void) data;
    GError *error = NULL;

    f->previous = g_get_current_dir ();
    f->directory = g_dir_make_tmp ("pam-test-XXXXXX", &error);
    g_assert_no_error (error);
    g_assert_cmpint (g_chdir (f->directory), ==, 0);

    f->runtime = g_strdup_printf ("run/%u", (unsigned) getuid ());
    f->marker = g_strconcat (f->runtime, "/oculus-remote-client", NULL);
    g_assert_cmpint (g_mkdir_with_parents (f->runtime, 0700), ==, 0);
    /* The test's executable is the agent's, unless a test says otherwise */
    char *self = g_file_read_link ("/proc/self/exe", &error);
    g_assert_no_error (error);
    g_assert_cmpint (symlink (self, AGENT_PATH), ==, 0);
    g_free (self);

    memset (&logind, 0, sizeof logind);
    logind.session = "1";
    logind.type = "wayland";
    logind.owner = getuid ();
    memset (&pam, 0, sizeof pam);
    pam.user = "someone";
    pam.typed = "1234";
    pam.set_item_result = PAM_SUCCESS;

    f->status = "yes";
    f->unlock = "unlocked\0password";
    f->unlock_length = sizeof "unlocked\0password" - 1;
    f->server = listen_on (SOCKET_PATH);
    f->stop = g_cancellable_new ();
    f->thread = g_thread_new ("oculus-pin", serve, f);
}

static void
tear_down (Fixture *f, gconstpointer data)
{
    (void) data;

    g_cancellable_cancel (f->stop);
    g_thread_join (f->thread);
    g_object_unref (f->server);
    g_object_unref (f->stop);

    const char *files[] = { f->marker, f->runtime, "run", SOCKET_PATH, "other.sock", AGENT_PATH };
    for (gsize i = 0; i < G_N_ELEMENTS (files); i++) {
        g_remove (files[i]);
    }

    g_assert_cmpint (g_chdir (f->previous), ==, 0);
    g_assert_cmpint (g_rmdir (f->directory), ==, 0);
    g_free (f->directory);
    g_free (f->previous);
    g_free (f->runtime);
    g_free (f->marker);
    g_free (f->received);
    g_clear_pointer (&pam.authtok, g_free);
    g_clear_pointer (&pam.error, g_free);
}

static void
local_session (Fixture *f, gconstpointer data)
{
    (void) f;
    (void) data;

    g_assert_true (caller_is_local ());
    g_assert_cmpint (logind.asked, ==, getppid ());
    logind.type = "x11";
    g_assert_true (caller_is_local ());
    /* A console, or a shell someone signed in to remotely */
    logind.type = "tty";
    g_assert_false (caller_is_local ());
    logind.type = NULL;
    g_assert_false (caller_is_local ());
    logind.type = "wayland";
    logind.remote = 1;
    g_assert_false (caller_is_local ());
}

/* The polkit agent is a user service: no session of its own */
static void
agent (Fixture *f, gconstpointer data)
{
    (void) f;
    (void) data;

    /* As if the parent were the agent: its executable stands in */
    char *parent = g_strdup_printf ("/proc/%ld/exe", (long) getppid ());
    g_assert_cmpint (g_remove (AGENT_PATH), ==, 0);
    g_assert_cmpint (symlink (parent, AGENT_PATH), ==, 0);
    g_free (parent);
    logind.session = NULL;
    logind.unit = AGENT_UNIT;
    logind.display = "2";
    g_assert_true (caller_is_local ());

    logind.remote = 1;
    g_assert_false (caller_is_local ());
    logind.remote = 0;
    logind.display = NULL;
    g_assert_false (caller_is_local ());
    logind.display = "2";

    /* What systemd-run --user pkttyagent looks like */
    logind.unit = "run-u1.service";
    g_assert_false (caller_is_local ());
    logind.unit = NULL;
    g_assert_false (caller_is_local ());
    logind.unit = AGENT_UNIT;

    logind.owner = getuid () + 1;
    g_assert_false (caller_is_local ());
    logind.owner = getuid ();

    /* Another program under the agent's name */
    g_assert_cmpint (g_remove (AGENT_PATH), ==, 0);
    g_assert_cmpint (symlink ("/usr/bin/true", AGENT_PATH), ==, 0);
    g_assert_false (caller_is_local ());
    g_assert_cmpint (g_remove (AGENT_PATH), ==, 0);
    g_assert_false (caller_is_local ());
}

static void
remote_client (Fixture *f, gconstpointer data)
{
    (void) data;

    g_assert_true (g_file_set_contents (f->marker, "", 0, NULL));
    g_assert_false (caller_is_local ());
    g_assert_cmpint (g_remove (f->marker), ==, 0);
    g_assert_true (caller_is_local ());
}

static int
authenticate (gboolean local_only)
{
    const char *arguments[] = { "local-only" };
    return pam_sm_authenticate (NULL, 0, local_only ? 1 : 0, arguments);
}

static void
pin_becomes_password (Fixture *f, gconstpointer data)
{
    (void) data;

    g_assert_cmpint (authenticate (TRUE), ==, PAM_IGNORE);
    g_assert_cmpstr (f->received, ==, "1234");
    g_assert_cmpstr (pam.authtok, ==, "password");
    g_assert_null (pam.error);

    pam.set_item_result = PAM_BUF_ERR;
    g_assert_cmpint (authenticate (FALSE), ==, PAM_AUTH_ERR);
    g_assert_cmpint (pam_sm_setcred (NULL, 0, 0, NULL), ==, PAM_IGNORE);
}

static void
refusals (Fixture *f, gconstpointer data)
{
    (void) data;
    const char *cases[][2] = {
        { "wrong", "Wrong PIN" },
        { "blocked", "Too many wrong PINs. Use your password." },
        { "stale", "Your password has changed. Sign in with it, then set up your PIN again." },
        { "unusable", "Your PIN no longer works on this computer. Sign in with your password, then set it up again." },
    };

    f->status = "stale";
    for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
        f->unlock = cases[i][0];
        f->unlock_length = strlen (cases[i][0]);
        g_assert_cmpint (authenticate (FALSE), ==, PAM_AUTH_ERR);
        g_assert_cmpstr (pam.error, ==, cases[i][1]);
        g_assert_null (pam.authtok);
    }

    /* What is not a PIN is left for the password modules */
    g_clear_pointer (&pam.error, g_free);
    f->unlock = "password";
    f->unlock_length = strlen (f->unlock);
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
    g_assert_null (pam.error);
}

/* Nothing is asked of oculus-pin, and nobody is prompted */
static void
left_alone (Fixture *f, gconstpointer data)
{
    (void) data;

    logind.remote = 1;
    g_assert_cmpint (authenticate (TRUE), ==, PAM_IGNORE);
    logind.remote = 0;

    pam.remote_host = "elsewhere";
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
    pam.remote_host = NULL;

    pam.user = NULL;
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
    pam.user = "someone";

    f->status = "no";
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
    f->status = "yes";

    pam.typed = NULL;
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
    g_assert_null (f->received);

    char *long_input = g_strnfill (BUFFER_SIZE, '1');
    pam.typed = long_input;
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
    g_free (long_input);
    g_assert_null (pam.authtok);
}

static void
no_service (Fixture *f, gconstpointer data)
{
    (void) f;
    (void) data;

    char reply[BUFFER_SIZE];
    g_assert_cmpint (g_rename (SOCKET_PATH, "other.sock"), ==, 0);
    g_assert_cmpint (request ("status", "someone", NULL, reply), ==, -1);
    g_assert_cmpint (authenticate (FALSE), ==, PAM_IGNORE);
}

int
main (int argc, char *argv[])
{
    g_test_init (&argc, &argv, NULL);

#define ADD(name) g_test_add ("/pam/" #name, Fixture, NULL, set_up, name, tear_down)
    ADD (local_session);
    ADD (agent);
    ADD (remote_client);
    ADD (pin_becomes_password);
    ADD (refusals);
    ADD (left_alone);
    ADD (no_service);

    return g_test_run ();
}
