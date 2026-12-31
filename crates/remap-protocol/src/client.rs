// SPDX-License-Identifier: GPL-3.0-or-later
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::time::timeout;
use uuid::Uuid;

use crate::wire::{ControlRequest, ControlResponse, read_frame, write_frame};
use crate::{CONTROL_PROTOCOL_VERSION, Command, CommandResult, ControlPaths, Diagnostic, Surface};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(15);

/// Stateless client for the authenticated per-user `remapd` control socket.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ControlClient {
    socket: PathBuf,
    surface: Surface,
    client_version: String,
}

impl ControlClient {
    /// Creates a client for the native default socket.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic when the native application-data path is missing.
    pub fn discover(
        surface: Surface,
        client_version: impl Into<String>,
    ) -> Result<Self, Diagnostic> {
        let paths = ControlPaths::discover()?;
        Ok(Self::new(paths.socket(), surface, client_version))
    }

    /// Creates a client for an explicit socket path.
    #[must_use]
    pub fn new(
        socket: impl AsRef<Path>,
        surface: Surface,
        client_version: impl Into<String>,
    ) -> Self {
        Self {
            socket: socket.as_ref().to_path_buf(),
            surface,
            client_version: client_version.into(),
        }
    }

    /// Sends one command over a fresh authenticated local connection.
    ///
    /// # Errors
    ///
    /// Returns the daemon's stable diagnostic or a bounded transport failure.
    pub async fn execute(&self, command: Command) -> Result<CommandResult, Diagnostic> {
        let request_id = Uuid::new_v4().to_string();
        let request = ControlRequest {
            protocol: CONTROL_PROTOCOL_VERSION.to_owned(),
            request_id: request_id.clone(),
            surface: self.surface,
            client_version: self.client_version.clone(),
            command,
        };
        let response = timeout(CONTROL_TIMEOUT, self.exchange(&request))
            .await
            .map_err(|_| {
                Diagnostic::new(
                    "E_DAEMON_TIMEOUT",
                    "the Remap daemon did not answer within 15 seconds",
                    Some(
                        "the request may have completed; check the current state before retrying"
                            .to_owned(),
                    ),
                    true,
                )
                .with_context("outcome", "unknown")
            })??;
        Self::validate_response(response, &request_id)
    }

    async fn exchange(&self, request: &ControlRequest) -> Result<ControlResponse, Diagnostic> {
        let mut stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|error| unreachable_daemon(&error))?;
        #[cfg(target_os = "linux")]
        self.require_service_peer(&stream)?;
        write_frame(&mut stream, request)
            .await
            .map_err(|error| control_io_error("send", &error))?;
        read_frame(&mut stream)
            .await
            .map_err(|error| control_io_error("receive", &error))
    }

    /// The directory's owner may replace the socket at any time, and root
    /// would follow it (ADR-0046). So before anything is sent, the listener
    /// must be the account that owns the directory.
    #[cfg(target_os = "linux")]
    fn require_service_peer(&self, stream: &UnixStream) -> Result<(), Diagnostic> {
        use std::os::unix::fs::MetadataExt;

        let owner = self
            .socket
            .parent()
            .and_then(|directory| std::fs::symlink_metadata(directory).ok())
            .map(|directory| directory.uid());
        let listener = stream.peer_cred().ok().map(|peer| peer.uid());
        if owner.is_some() && owner == listener {
            return Ok(());
        }
        Err(Diagnostic::new(
            "E_CONTROL_PEER",
            "another account answered in place of the Remap daemon, so nothing was sent",
            Some("check who can write to Remap's data directory, then restart remapd".to_owned()),
            false,
        ))
    }

    fn validate_response(
        response: ControlResponse,
        request_id: &str,
    ) -> Result<CommandResult, Diagnostic> {
        if response.protocol != CONTROL_PROTOCOL_VERSION {
            return Err(Diagnostic::protocol(format!(
                "daemon answered with unsupported protocol '{}'",
                response.protocol
            )));
        }
        if response.request_id != request_id {
            return Err(Diagnostic::protocol(
                "daemon response correlation identifier did not match the request",
            ));
        }
        match (response.result, response.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(error),
            _ => Err(Diagnostic::protocol(
                "daemon response must contain exactly one result or error",
            )),
        }
    }
}

fn unreachable_daemon(error: &io::Error) -> Diagnostic {
    #[cfg(target_os = "linux")]
    let elsewhere = crate::paths::installed_for_another_account();
    #[cfg(not(target_os = "linux"))]
    let elsewhere = false;
    let mut diagnostic = Diagnostic::daemon_unavailable();
    let absent = matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    );
    if elsewhere && absent {
        "Remap on this computer runs as another account, so it is managed with 'sudo remap'"
            .clone_into(&mut diagnostic.message);
        diagnostic.hint = Some("use 'sudo remap' if you administer this computer".to_owned());
    }
    diagnostic
}

fn control_io_error(phase: &str, error: &io::Error) -> Diagnostic {
    if error.kind() == io::ErrorKind::InvalidData {
        return Diagnostic::protocol(format!("could not {phase} a valid control frame: {error}"));
    }
    Diagnostic::new(
        "E_CONTROL_TRANSPORT",
        format!("the daemon connection closed during control {phase}"),
        Some("the request may have completed; check the current state before retrying".to_owned()),
        true,
    )
    .with_context("outcome", "unknown")
    .with_context("phase", phase)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    use super::{Command, ControlClient, Surface};

    #[tokio::test]
    async fn nothing_is_sent_to_a_listener_the_directory_owner_does_not_run()
    -> Result<(), Box<dyn std::error::Error>> {
        if nix::unistd::Uid::current().is_root() {
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let socket = root.path().join("control.sock");
        let listener = UnixListener::bind(&socket)?;
        let own = ControlClient::new(&socket, Surface::Cli, "test");
        let stream = tokio::net::UnixStream::connect(&socket).await?;
        assert!(own.require_service_peer(&stream).is_ok());

        drop((stream, listener));
        let gone = own.execute(Command::Status).await;
        assert!(gone.is_err_and(|error| error.code == "E_DAEMON_UNAVAILABLE"));

        // `/tmp` belongs to root, so this account's listener is not its service.
        let shared = std::path::PathBuf::from(format!("/tmp/remap-{}.sock", uuid::Uuid::new_v4()));
        let listener = UnixListener::bind(&shared)?;
        let foreign = ControlClient::new(&shared, Surface::Cli, "test");
        let refused = foreign.execute(Command::Status).await;
        let (mut stream, _address) = listener.accept().await?;
        std::fs::remove_file(&shared)?;
        assert!(refused.is_err_and(|error| error.code == "E_CONTROL_PEER"));
        let mut received = Vec::new();
        assert_eq!(stream.read_to_end(&mut received).await?, 0);
        Ok(())
    }
}
