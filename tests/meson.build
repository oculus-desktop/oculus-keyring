# Built only for `meson test`
src = meson.project_source_root() / 'src'

test_deps = [glib_dep, gtk_dep, granite_dep, dependency('gio-unix-2.0')]

schemas = custom_target(
    'test-schemas',
    output: 'gschemas.compiled',
    command: [
        find_program('glib-compile-schemas'), '--strict', '--targetdir=@OUTDIR@',
        meson.project_source_root() / 'data',
    ],
    build_by_default: false,
)

test_env = environment({
    'GSETTINGS_SCHEMA_DIR': meson.current_build_dir(),
    'GSETTINGS_BACKEND': 'memory',
})

test('manager', executable(
    'test-manager',
    'ManagerTest.vala', 'Helpers.vala', src / 'manager' / 'MainWindow.vala', src / 'manager' / 'Rows.vala',
    dependencies: [test_deps, dependency('libsecret-1')],
    build_by_default: false,
), env: test_env, depends: schemas)

test('unlock', executable(
    'test-unlock',
    'UnlockTest.vala', 'Helpers.vala', src / 'unlock' / 'Unlock.vala',
    dependencies: [test_deps, meson.get_compiler('vala').find_library('posix')],
    build_by_default: false,
), env: test_env, depends: schemas)

# The test includes the module's source, with its paths pointed into a temporary directory and with logind and
# PAM replaced by the test's own. The socket calls are the real ones.
wrapped = ['sd_pid_get_session', 'sd_pid_get_user_unit', 'sd_pid_get_owner_uid', 'sd_uid_get_display',
           'sd_session_is_remote', 'sd_session_get_type']
link_args = []
foreach name : wrapped
    link_args += '-Wl,--wrap=' + name
endforeach

test('pam', executable(
    'test-pam',
    'PamTest.c',
    c_args: '-D_GNU_SOURCE',
    link_args: link_args,
    dependencies: [dependency('gio-2.0'), dependency('libsystemd'), meson.get_compiler('c').find_library('pam')]
))
