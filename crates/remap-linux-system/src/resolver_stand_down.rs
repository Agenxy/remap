// SPDX-License-Identifier: GPL-3.0-or-later
//! Ordinary DNS whenever the resolver supervisor is not running (ADR-0048).
//!
//! systemd runs this after the supervisor ends for any reason: stopped at any
//! point of its work, failed, or killed. Nobody supervises the link then, so
//! it must not depend on Remap to resolve names.

use std::io;
use std::time::Duration;

use remap_linux::{
    ActivationPhase, ActivationRecord, LinuxErrorKind, LinuxResult, RearmDamping, ResolverFallback,
};

use crate::channel::SystemChannel;
use crate::manager::SystemdManager;
use crate::native_transaction::NativeResolverTransaction;
use crate::resolver_fallback::invalidate_plan;
use crate::resolver_worker::{platform_error, platform_error_is_unavailable};
use crate::supervisor::{SupervisorConfig, rebase_after_observation};

/// Well inside systemd's own stop timeout. The restoration is journaled, so
/// one that is cut off resumes when the service starts.
const STAND_DOWN_TIMEOUT: Duration = Duration::from_secs(10);
const STAND_DOWN_RETRY: Duration = Duration::from_millis(250);

/// Restores ordinary DNS after the supervisor ended. `requested` says that it
/// was asked to stop, which is not a fault and never lengthens the wait before
/// Remap DNS returns.
///
/// Nothing is written while an install, update, repair or removal runs, since
/// it accounts for the link itself, while the computer shuts down, for an
/// installation that is not complete, or on a link that no longer holds
/// Remap's state.
pub(crate) async fn stand_down(config: SupervisorConfig, requested: bool) -> io::Result<()> {
    if crate::authority::lifecycle_in_progress()
        || host_is_stopping()
        || crate::runtime_authority::authorize().is_err()
    {
        return Ok(());
    }
    let deadline = tokio::time::Instant::now() + STAND_DOWN_TIMEOUT;
    let bypassed = loop {
        match attempt(&config, requested) {
            Ok(Attempt::Settled(bypassed)) => break bypassed,
            Ok(Attempt::Again) => {}
            Err(error) if platform_error_is_unavailable(&error) => {}
            Err(error) => return Err(error),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ordinary DNS was not restored because the network connection did not settle",
            ));
        }
        tokio::time::sleep(STAND_DOWN_RETRY).await;
    };
    let Some(plan) = bypassed else {
        return Ok(());
    };
    eprintln!(
        "the resolver supervisor is not running; ordinary DNS restored; Remap DNS returns when this service runs again"
    );
    let channel = SystemChannel::new(config.system_socket, config.daemon_uid);
    invalidate_plan(&channel, plan).await;
    Ok(())
}

enum Attempt {
    /// Ordinary DNS is in effect. Carries the identity of the daemon's plan
    /// when this attempt ended it.
    Settled(Option<(uuid::Uuid, u64)>),
    /// The link or its record is still changing.
    Again,
}

fn attempt(config: &SupervisorConfig, requested: bool) -> io::Result<Attempt> {
    let mut transaction = NativeResolverTransaction::connect(config)?;
    let Some(record) = transaction.load().map_err(platform_error)? else {
        return Ok(Attempt::Settled(None));
    };
    match record.phase() {
        ActivationPhase::Bypassed => return Ok(Attempt::Settled(None)),
        ActivationPhase::Active => {}
        // The supervisor ended inside a journaled step: finish or undo it.
        _ => {
            if let Err(error) = transaction.recover() {
                transaction.abort_activation().map_err(platform_error)?;
                eprintln!("an interrupted resolver change was undone: {error}");
            }
            return Ok(Attempt::Again);
        }
    }
    let Some(observed) = settled(transaction.startup_observation(config.link))?.flatten() else {
        return Ok(Attempt::Again);
    };
    // The network may have changed the link just before the supervisor ended.
    // Adopting that change first restores the settings the network offers now.
    if transaction
        .observation_requires_rebase(&record, &observed)
        .map_err(platform_error)?
    {
        rebase_after_observation(&mut transaction, &observed)?;
        return Ok(Attempt::Again);
    }
    let period = period(&record, requested);
    Ok(
        settled(transaction.bypass_observed(&observed, period))?.map_or(
            Attempt::Again,
            |bypassed| {
                let metadata = bypassed.metadata();
                Attempt::Settled(Some((metadata.activation_id(), metadata.generation())))
            },
        ),
    )
}

/// A refusal that precedes any write and may pass is one to try again.
fn settled<T>(result: LinuxResult<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if matches!(
                error.kind(),
                LinuxErrorKind::UnstableObservation | LinuxErrorKind::ResolverUnavailable
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(platform_error(error)),
    }
}

/// The wait the next start owes: the base after a requested stop, and
/// ADR-0036's growing one after a fault, so a failing supervisor does not
/// switch DNS back and forth.
fn period(record: &ActivationRecord, requested: bool) -> Duration {
    if requested {
        return RearmDamping::STANDARD.base();
    }
    ResolverFallback::resumed(RearmDamping::STANDARD, false, record.rearm_after_healthy())
        .bypass_period(Duration::ZERO)
}

/// A manager that cannot be asked does not hold back ordinary DNS.
fn host_is_stopping() -> bool {
    SystemdManager::connect_bounded()
        .and_then(|manager| manager.host_is_stopping())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use remap_linux::{LinuxError, LinuxErrorKind};

    use super::settled;

    #[test]
    fn only_a_refusal_that_may_pass_is_tried_again() {
        let refused = |kind| settled::<()>(Err(LinuxError::new(kind, "refused")));
        assert!(matches!(settled(Ok(1)), Ok(Some(1))));
        assert!(matches!(
            refused(LinuxErrorKind::UnstableObservation),
            Ok(None)
        ));
        assert!(matches!(
            refused(LinuxErrorKind::ResolverUnavailable),
            Ok(None)
        ));
        assert!(refused(LinuxErrorKind::OwnershipConflict).is_err());
        assert!(refused(LinuxErrorKind::Persistence).is_err());
    }
}
