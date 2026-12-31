// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether a network interface has a physical connection.

use std::path::Path;

/// The kernel's view of an interface's physical connection, which
/// systemd-resolved also follows. `NetworkManager` keeps a device activated for
/// several seconds after its cable is pulled.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Carrier {
    /// Connected, or the kernel does not say.
    Present,
    /// A cable is out.
    Lost,
    /// A Wi-Fi network is out of reach, or the adapter is changing between
    /// access points.
    WirelessLost,
}

impl Carrier {
    /// Reads the state of `interface_name`. Anything but a clear report of no
    /// connection counts as connected, so nothing is changed on a guess.
    #[must_use]
    pub fn read(interface_name: &str) -> Self {
        Self::read_from(&Path::new("/sys/class/net").join(interface_name))
    }

    fn read_from(interface: &Path) -> Self {
        let lost = std::fs::read_to_string(interface.join("carrier"))
            .is_ok_and(|carrier| carrier.trim() == "0");
        match (lost, interface.join("phy80211").exists()) {
            (false, _) => Self::Present,
            (true, false) => Self::Lost,
            (true, true) => Self::WirelessLost,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Carrier;

    #[test]
    fn only_a_clear_report_of_no_connection_counts_as_lost() -> std::io::Result<()> {
        let interface = tempfile::tempdir()?;
        assert_eq!(Carrier::read_from(interface.path()), Carrier::Present);
        for (reported, expected) in [
            ("1\n", Carrier::Present),
            ("", Carrier::Present),
            ("0\n", Carrier::Lost),
        ] {
            std::fs::write(interface.path().join("carrier"), reported)?;
            assert_eq!(Carrier::read_from(interface.path()), expected);
        }
        std::fs::create_dir(interface.path().join("phy80211"))?;
        assert_eq!(Carrier::read_from(interface.path()), Carrier::WirelessLost);
        Ok(())
    }
}
