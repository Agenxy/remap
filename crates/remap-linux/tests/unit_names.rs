// SPDX-License-Identifier: GPL-3.0-or-later
//! Every unit Remap installs names itself in `systemctl status` and the journal.

use std::path::Path;

use remap_linux::{
    LinkIndex, LinuxError, LinuxErrorKind, LinuxResult, ResolverLinkManager,
    ResolverSupervisorIdentity, ResolverSupervisorLink, ServiceIdentity, SocketContract,
    SystemdUnitSet,
};

fn installable_units() -> LinuxResult<SystemdUnitSet> {
    let identity = ServiceIdentity::new("remap", "remap", "/usr/libexec/remap/remapd")?;
    let supervisor = ResolverSupervisorIdentity::new(
        "/usr/libexec/remap/remap-linux-system",
        ResolverSupervisorLink::new(
            LinkIndex::new(7)?,
            "eth0",
            ResolverLinkManager::SystemdResolved,
        )?,
        1000,
        1001,
        "/var/lib/remap-system",
        "/var/lib/remap/system.sock",
    )?;
    SystemdUnitSet::generate_installable(&identity, &supervisor, &SocketContract::remap())
}

#[test]
fn each_service_logs_under_its_own_unit_name() -> LinuxResult<()> {
    let units = installable_units()?;
    let resolver = units
        .resolver_service()
        .ok_or_else(|| LinuxError::new(LinuxErrorKind::InvalidState, "missing resolver unit"))?;
    assert!(units.service().contains("\nSyslogIdentifier=remapd\n"));
    assert!(resolver.contains("\nDescription=Remap DNS resolver supervisor\n"));
    // The supervisor's executable is remap-linux-system; the journal names the unit.
    assert!(resolver.contains("\nSyslogIdentifier=remap-resolver\n"));
    Ok(())
}

#[test]
fn the_daemon_sees_no_home_but_its_own_accounts() -> LinuxResult<()> {
    let identity = ServiceIdentity::new("ada", "ada", "/usr/libexec/remap/remapd")?;
    let service = |identity: &ServiceIdentity| {
        SystemdUnitSet::generate(identity, &SocketContract::remap())
            .map(|units| units.service().to_owned())
    };
    assert!(service(&identity)?.contains("\nProtectHome=yes\n"));

    let open = service(&identity.clone().with_home(Path::new("/home/ada")))?;
    assert!(open.contains(concat!(
        "\nTemporaryFileSystem=/home:ro,mode=0755\n",
        "InaccessiblePaths=-/root -/run/user\n",
        "BindReadOnlyPaths=-/home/ada\n",
        "ProtectHostname=yes\n",
    )));

    // systemd follows links as root, so a source the account could swap for a
    // link would show it another account's files.
    assert_eq!(open.matches("BindReadOnlyPaths").count(), 1);

    // Nothing that a unit file could read as something else opens a home.
    for unsafe_home in [
        "/",
        "/home",
        "home/ada",
        "/root",
        "/home/..",
        "/srv/ada",
        "/home/ada b",
        "/home/%u",
        "/home/a:/etc",
    ] {
        let closed = service(&identity.clone().with_home(Path::new(unsafe_home)))?;
        assert!(closed.contains("\nProtectHome=yes\n"), "{unsafe_home}");
        assert!(!closed.contains("BindReadOnlyPaths"), "{unsafe_home}");
    }
    Ok(())
}

#[test]
fn each_socket_says_what_it_carries_and_where() -> LinuxResult<()> {
    let units = installable_units()?;
    let descriptions: Vec<_> = units
        .sockets()
        .values()
        .filter_map(|unit| unit.lines().find(|line| line.starts_with("Description=")))
        .collect();
    assert_eq!(
        descriptions,
        [
            "Description=Remap DNS over TCP on 127.0.0.1:53",
            "Description=Remap DNS over UDP on 127.0.0.1:53",
            "Description=Remap HTTP gateway on 127.0.0.1:80",
        ]
    );
    Ok(())
}
