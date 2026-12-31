// SPDX-License-Identifier: GPL-3.0-or-later
//! Ordinary DNS whenever the resolver supervisor is not running (ADR-0048).
//!
//! systemd runs this after the supervisor ends for any reason: stopped at any
//! point of its work, failed, or killed. Nobody supervises the link then, so
//! it must not depend on Remap to resolve names.

use std::io;
use std::time::Duration;

use remap_linux::{
    ActivationPhase, ActivationRecord, LinuxError, LinuxErrorKind, LinuxResult, RearmDamping,
    ResolverFallback, SystemdResolved,
};

use crate::channel::SystemChannel;
use crate::manager::SystemdManager;
use crate::native_transaction::NativeResolverTransaction;
use crate::resolver_fallback::invalidate_plan;
use crate::resolver_generation::timestamp_after;
use crate::resolver_worker::platform_error;
use crate::supervisor::SupervisorConfig;

/// Well inside systemd's own stop timeout. The restoration is journaled, so
/// one that is cut off resumes when the service starts.
const STAND_DOWN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a change the network manager already accepted may take to show.
const LATE_CHANGE: Duration = Duration::from_secs(1);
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
    let started = tokio::time::Instant::now();
    let deadline = started + STAND_DOWN_TIMEOUT;
    let bypassed = loop {
        match attempt(&config, requested, started.elapsed() >= LATE_CHANGE) {
            Ok(Attempt::Settled(bypassed)) => break bypassed,
            Ok(Attempt::Again) => {}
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
    /// Nothing is left to do. Carries the identity of the daemon's plan
    /// when this attempt ended it.
    Settled(Option<(uuid::Uuid, u64)>),
    /// The link or its record is still changing.
    Again,
}

/// What an ended supervisor left to do, from its record and the live link.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Remaining {
    /// Ordinary DNS is in effect, or the next start alone may continue.
    Nothing,
    /// Remap's DNS is in effect and complete.
    Restore,
    /// A journaled step was cut off and must be carried through.
    Finish,
    /// A return to Remap DNS was cut off and is undone, which ends bypassed.
    Undo,
}

/// A link that no longer uses Remap's DNS already resolves names, so nothing
/// may put Remap back on it here. The only journaled step that is undone is
/// one whose undoing keeps the activation record: an installation that lost it
/// could not start again.
const fn remaining(
    phase: ActivationPhase,
    bypassed_before: bool,
    link_uses_remap: bool,
) -> Remaining {
    match phase {
        ActivationPhase::Bypassing { .. } => Remaining::Finish,
        ActivationPhase::Applying { .. } if bypassed_before => Remaining::Undo,
        ActivationPhase::Aborting { .. } if bypassed_before => Remaining::Finish,
        ActivationPhase::Applying { .. } if link_uses_remap => Remaining::Finish,
        ActivationPhase::Active if link_uses_remap => Remaining::Restore,
        ActivationPhase::Applying { .. }
        | ActivationPhase::Active
        | ActivationPhase::Aborting { .. }
        | ActivationPhase::Restoring { .. }
        | ActivationPhase::Bypassed => Remaining::Nothing,
    }
}

fn attempt(config: &SupervisorConfig, requested: bool, waited: bool) -> io::Result<Attempt> {
    let Some(held) = settled(SystemdResolved::holds_link(config.link))? else {
        return Ok(Attempt::Again);
    };
    if !held {
        return Ok(Attempt::Settled(None));
    }
    let mut transaction = match NativeResolverTransaction::connect(config) {
        Ok(transaction) => transaction,
        Err(error) if may_pass(&error) => return Ok(Attempt::Again),
        Err(error) => return Err(error),
    };
    let Some(record) = transaction.load().map_err(platform_error)? else {
        return Ok(Attempt::Settled(None));
    };
    let Some(link) = settled(transaction.link_state(config.link))? else {
        return Ok(Attempt::Again);
    };
    let link_uses_remap = link.dns_servers() == record.owned().dns_servers();
    let bypassed_before = record.rearm_after_healthy().is_some();
    match remaining(record.phase(), bypassed_before, link_uses_remap) {
        // A change sent just before the supervisor ended may still arrive.
        Remaining::Nothing
            if !waited && matches!(record.phase(), ActivationPhase::Applying { .. }) =>
        {
            Ok(Attempt::Again)
        }
        Remaining::Nothing => Ok(Attempt::Settled(None)),
        Remaining::Finish => settled(transaction.recover()).map(|_recovered| Attempt::Again),
        Remaining::Undo => settled(transaction.abort_activation()).map(|_undone| Attempt::Again),
        Remaining::Restore => restore(&mut transaction, &record, config, requested),
    }
}

fn restore(
    transaction: &mut NativeResolverTransaction,
    record: &ActivationRecord,
    config: &SupervisorConfig,
    requested: bool,
) -> io::Result<Attempt> {
    let Some(observed) = settled(transaction.startup_observation(config.link))?.flatten() else {
        return Ok(Attempt::Again);
    };
    let Some(changed) = settled(transaction.observation_requires_rebase(record, &observed))? else {
        return Ok(Attempt::Again);
    };
    if changed {
        // The network changed other settings while the link kept Remap's DNS.
        // Adopting them first restores what the network offers now.
        let (generation, created) = timestamp_after(Some(record.metadata().generation()))?;
        settled(transaction.rebase_observed(generation, created, &observed))?;
        return Ok(Attempt::Again);
    }
    let bypassed = settled(transaction.bypass_observed(&observed, period(record, requested)))?;
    Ok(bypassed.map_or(Attempt::Again, |bypassed| {
        let metadata = bypassed.metadata();
        Attempt::Settled(Some((metadata.activation_id(), metadata.generation())))
    }))
}

/// A refusal because the link, its manager or a timed-out change is still
/// settling is one to look at again. The journal keeps every step exact.
const fn passes(kind: LinuxErrorKind) -> bool {
    matches!(
        kind,
        LinuxErrorKind::InvalidScope
            | LinuxErrorKind::UnstableObservation
            | LinuxErrorKind::ResolverUnavailable
            | LinuxErrorKind::OwnershipConflict
    )
}

fn settled<T>(result: LinuxResult<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if passes(error.kind()) => Ok(None),
        Err(error) => Err(platform_error(error)),
    }
}

fn may_pass(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<LinuxError>())
        .is_some_and(|error| passes(error.kind()))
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
    use remap_linux::{ActivationPhase, LinuxError, LinuxErrorKind};

    use super::{Remaining, remaining, settled};

    #[test]
    fn only_a_refusal_that_may_pass_is_tried_again() {
        let refused = |kind| settled::<()>(Err(LinuxError::new(kind, "refused")));
        assert!(matches!(settled(Ok(1)), Ok(Some(1))));
        for passing in [
            LinuxErrorKind::InvalidScope,
            LinuxErrorKind::UnstableObservation,
            LinuxErrorKind::ResolverUnavailable,
            LinuxErrorKind::OwnershipConflict,
        ] {
            assert!(matches!(refused(passing), Ok(None)));
        }
        assert!(refused(LinuxErrorKind::RecoveryRequired).is_err());
        assert!(refused(LinuxErrorKind::Persistence).is_err());
    }

    #[test]
    fn a_link_with_ordinary_dns_is_never_put_back_on_remap() {
        for bypassed_before in [false, true] {
            assert_eq!(
                remaining(ActivationPhase::Active, bypassed_before, false),
                Remaining::Nothing
            );
        }
        for completed_steps in 0..=3 {
            let applying = ActivationPhase::Applying { completed_steps };
            assert_eq!(remaining(applying, false, false), Remaining::Nothing);
            assert_eq!(remaining(applying, true, false), Remaining::Undo);
        }
    }

    #[test]
    fn nothing_that_would_forget_the_activation_is_undone_or_finished() {
        for link_uses_remap in [false, true] {
            for completed_steps in 0..=3 {
                let applying = ActivationPhase::Applying { completed_steps };
                assert_ne!(remaining(applying, false, link_uses_remap), Remaining::Undo);
                assert_eq!(remaining(applying, true, link_uses_remap), Remaining::Undo);
                for forgetting in [
                    ActivationPhase::Aborting {
                        applied_steps: 3,
                        completed_steps,
                    },
                    ActivationPhase::Restoring { completed_steps },
                ] {
                    assert_eq!(
                        remaining(forgetting, false, link_uses_remap),
                        Remaining::Nothing
                    );
                }
            }
        }
    }

    #[test]
    fn a_link_on_remap_is_restored_and_a_cut_off_restoration_is_finished() {
        for bypassed_before in [false, true] {
            assert_eq!(
                remaining(ActivationPhase::Active, bypassed_before, true),
                Remaining::Restore
            );
            for link_uses_remap in [false, true] {
                assert_eq!(
                    remaining(
                        ActivationPhase::Bypassing { completed_steps: 1 },
                        bypassed_before,
                        link_uses_remap
                    ),
                    Remaining::Finish
                );
            }
        }
        assert_eq!(
            remaining(
                ActivationPhase::Applying { completed_steps: 1 },
                false,
                true
            ),
            Remaining::Finish
        );
        assert_eq!(
            remaining(ActivationPhase::Bypassed, true, true),
            Remaining::Nothing
        );
    }
}
