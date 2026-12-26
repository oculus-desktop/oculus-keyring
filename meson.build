project(
    'com.oculusdesktop.keyring',
    'vala', 'c',
    version: '27.0',
    meson_version: '>=0.61.0'
)

gnome = import('gnome')

add_project_arguments('-DGETTEXT_PACKAGE="@0@"'.format(meson.project_name()), language: 'c')

prefix = get_option('prefix')
libexecdir = prefix / get_option('libexecdir')
datadir = prefix / get_option('datadir')

glib_dep = dependency('glib-2.0', version: '>=2.74')
gtk_dep = dependency('gtk4', version: '>=4.10')
granite_dep = dependency('granite-9', version: '>=9.0.0')

# The PAM helper in helper/ is Rust and is built with cargo (see the spec in oculus-desktop/packages)

executable(
    meson.project_name(),
    'src/manager/Application.vala',
    'src/manager/MainWindow.vala',
    'src/manager/Rows.vala',
    dependencies: [glib_dep, gtk_dep, granite_dep, dependency('libsecret-1')],
    install: true
)

executable(
    'oculus-keyring-unlock',
    'src/unlock/Unlock.vala',
    'src/unlock/Main.vala',
    dependencies: [glib_dep, gtk_dep, granite_dep, dependency('gio-unix-2.0'), meson.get_compiler('vala').find_library('posix')],
    install: true,
    install_dir: libexecdir
)

# pam_oculus_pin, the screens' side of PIN sign-in; the service it talks to is helper/src/bin/oculus-pin.rs
# local-only also trusts the polkit agent, from oculus-pantheon-agent-polkit
agent_path = prefix / get_option('libexecdir') / 'policykit-1-pantheon' / 'io.elementary.desktop.agent-polkit'
shared_module(
    'pam_oculus_pin',
    'pam/pam_oculus_pin.c',
    name_prefix: '',
    c_args: ['-DAGENT_PATH="@0@"'.format(agent_path)],
    dependencies: [meson.get_compiler('c').find_library('pam'), dependency('libsystemd')],
    install: true,
    install_dir: get_option('libdir') / 'security'
)

systemd_unit_dir = prefix / 'lib' / 'systemd' / 'system'
install_data('data/oculus-pin.socket', 'data/oculus-pin@.service', install_dir: systemd_unit_dir)

subdir('data')
subdir('tests')

install_data('libexec/oculus-keyring-pam-auth', install_dir: libexecdir, install_mode: 'rwxr-xr-x')

gnome.post_install(glib_compile_schemas: true, gtk_update_icon_cache: true, update_desktop_database: true)
