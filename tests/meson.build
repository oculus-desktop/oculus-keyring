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
