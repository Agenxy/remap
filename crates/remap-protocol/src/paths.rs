// SPDX-License-Identifier: GPL-3.0-or-later
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use nix::unistd::{Uid, User};

use crate::Diagnostic;

/// Native filesystem locations used by a per-user Remap daemon.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ControlPaths {
    data_dir: PathBuf,
    database: PathBuf,
    lock: PathBuf,
    socket: PathBuf,
    system_socket: PathBuf,
}

impl ControlPaths {
    /// Resolves the operating system's native per-user application-data path.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic when the platform cannot supply a user data path.
    pub fn discover() -> Result<Self, Diagnostic> {
        native_data_directory().map(Self::under)
    }

    /// Builds deterministic paths under an explicit root for tests and tools.
    #[must_use]
    pub fn under(root: impl AsRef<Path>) -> Self {
        let data_dir = root.as_ref().to_path_buf();
        Self {
            database: data_dir.join("registry.sqlite3"),
            lock: data_dir.join("authority.lock"),
            socket: data_dir.join("control.sock"),
            system_socket: data_dir.join("system.sock"),
            data_dir,
        }
    }

    /// Returns the private data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the registry database path.
    #[must_use]
    pub fn database(&self) -> &Path {
        &self.database
    }

    /// Returns the lifetime lock that excludes a second authority.
    #[must_use]
    pub fn lock(&self) -> &Path {
        &self.lock
    }

    /// Returns the local-control socket path.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Returns the root-only resolver-supervisor socket path.
    #[must_use]
    pub fn system_socket(&self) -> &Path {
        &self.system_socket
    }
}

fn native_data_directory() -> Result<PathBuf, Diagnostic> {
    #[cfg(target_os = "macos")]
    {
        return Ok(native_home_directory()?
            .join("Library")
            .join("Application Support")
            .join("org.Agenxy.Remap"));
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(path) = installed_data_directory() {
            return Ok(path);
        }
        if let Some(path) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from)
            && path.is_absolute()
        {
            return Ok(path.join("remap"));
        }
        return Ok(native_home_directory()?.join(".local/share/remap"));
    }
    #[allow(unreachable_code)]
    Err(data_path_error(
        "this operating system has no implemented Remap data-directory policy",
    ))
}

/// Whether an installed service exists that this account may not manage.
#[cfg(target_os = "linux")]
pub(crate) fn installed_for_another_account() -> bool {
    // Uninstalling keeps the registry, so the program must be there too.
    Path::new("/usr/libexec/remap/current/remapd").exists()
        && owned_by_another(Path::new("/var/lib/remap"), Uid::current().as_raw())
}

#[cfg(target_os = "linux")]
fn owned_by_another(path: &Path, caller: u32) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|found| found.is_dir() && caller != 0 && found.uid() != caller)
}

#[cfg(target_os = "linux")]
fn installed_data_directory() -> Option<PathBuf> {
    installed_registry(PathBuf::from("/var/lib/remap"), Uid::current().as_raw())
}

/// The installed registry at `path`, if `caller` may manage it: the account
/// the service runs as, or root (ADR-0046).
#[cfg(target_os = "linux")]
fn installed_registry(path: PathBuf, caller: u32) -> Option<PathBuf> {
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    let service = metadata.uid();
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || (caller != 0 && caller != service)
        || metadata.mode() & 0o777 != 0o700
    {
        return None;
    }
    let socket = std::fs::symlink_metadata(path.join("control.sock")).ok()?;
    if socket.file_type().is_symlink()
        || !socket.file_type().is_socket()
        || socket.uid() != service
        || socket.mode() & 0o777 != 0o600
    {
        return None;
    }
    Some(path)
}

fn native_home_directory() -> Result<PathBuf, Diagnostic> {
    let user = User::from_uid(Uid::current())
        .map_err(|_| data_path_error("the operating system user record could not be read"))?
        .ok_or_else(|| {
            data_path_error("the current user has no operating system account record")
        })?;
    if !user.dir.is_absolute() {
        return Err(data_path_error(
            "the operating system user record contains a relative home directory",
        ));
    }
    Ok(user.dir)
}

fn data_path_error(message: &str) -> Diagnostic {
    Diagnostic::new(
        "E_DATA_PATH",
        message,
        Some("run Remap from a normal signed-in user session".to_owned()),
        false,
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    use super::{Uid, installed_registry, owned_by_another};

    #[test]
    fn only_the_service_account_or_root_finds_the_installed_registry() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().to_owned();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        let service = Uid::current().as_raw();
        assert_eq!(installed_registry(path.clone(), service), None);

        let socket = path.join("control.sock");
        let _listener = UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            installed_registry(path.clone(), service),
            Some(path.clone())
        );
        assert_eq!(installed_registry(path.clone(), 0), Some(path.clone()));
        assert_eq!(installed_registry(path.clone(), service + 1), None);
        assert!(owned_by_another(&path, service + 1));
        assert!(!owned_by_another(&path, service));
        assert!(!owned_by_another(&path, 0));
        assert!(!owned_by_another(&path.join("missing"), service + 1));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750))?;
        assert_eq!(installed_registry(path, 0), None);
        Ok(())
    }
}
