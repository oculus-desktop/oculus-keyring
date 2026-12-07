configuration = configuration_data()
configuration.set('libexecdir', libexecdir)

install_data('com.oculusdesktop.keyring.desktop', install_dir: datadir / 'applications')
install_data('com.oculusdesktop.keyring.gschema.xml', install_dir: datadir / 'glib-2.0' / 'schemas')

configure_file(
    input: 'com.oculusdesktop.keyring.unlock.desktop.in',
    output: 'com.oculusdesktop.keyring.unlock.desktop',
    configuration: configuration,
    install_dir: get_option('sysconfdir') / 'xdg' / 'autostart'
)
configure_file(
    input: 'org.gnome.keyring.SystemPrompter.service.in',
    output: 'org.gnome.keyring.SystemPrompter.service',
    configuration: configuration,
    install_dir: datadir / 'dbus-1' / 'services'
)

foreach size : ['16', '24', '32', '48', '64', '128']
    install_data(
        'icons' / size + '.svg',
        rename: meson.project_name() + '.svg',
        install_dir: datadir / 'icons' / 'hicolor' / size + 'x' + size / 'apps'
    )
endforeach
