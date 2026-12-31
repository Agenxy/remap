// SPDX-License-Identifier: GPL-3.0-or-later
//! Ordinary DNS when somebody stops Remap's DNS service (ADR-0048).
//!
//! Until this step a stopped supervisor left the link on loopback. With
//! nobody left to publish a plan, or with nothing listening at all, no name
//! resolved on the computer until the service was started again.

use std::io;
use std::time::Duration;

use remap_linux::{ActivationPhase, ActivationRecord, RearmDamping};

use crate::channel::SystemChannel;
use crate::manager::SystemdManager;
use crate::native_transaction::NativeResolverTransaction;
use crate::resolver_fallback::invalidate_plan;
use crate::resolver_worker::{BoundedWorker, platform_error};

/// Well inside systemd's own stop timeout. The restoration is journaled, so
/// one that is cut off resumes when the service starts.
const STAND_DOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Restores ordinary DNS before a supervisor that was asked to stop exits.
///
/// Nothing is written when an install, update, repair or removal asked for
/// the stop, since it accounts for the link itself, nor when the computer is
/// shutting down, nor when the link no longer holds exactly Remap's state.
pub(crate) async fn stand_down(
    transaction: &BoundedWorker<NativeResolverTransaction>,
    channel: &SystemChannel,
    record: &ActivationRecord,
) -> io::Result<()> {
    if !must_stand_down(
        record.phase(),
        crate::authority::lifecycle_in_progress(),
        host_is_stopping(),
    ) {
        return Ok(());
    }
    let link = record.owned().link();
    // An asked-for stop is not a fault, so it never lengthens the wait.
    let period = RearmDamping::STANDARD.base();
    let restoration = transaction.call_settled(move |transaction| {
        let Some(observed) = transaction.startup_observation(link)? else {
            return Ok(None);
        };
        transaction.bypass_observed(&observed, period).map(Some)
    });
    let restored = tokio::time::timeout(STAND_DOWN_TIMEOUT, restoration)
        .await
        .map_err(|_elapsed| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "restoring ordinary DNS before stopping has an unknown bounded outcome",
            )
        })??
        .map_err(platform_error)?;
    let Some(bypassed) = restored else {
        eprintln!("the resolver link is not available, so nothing was written before stopping");
        return Ok(());
    };
    let metadata = bypassed.metadata();
    invalidate_plan(channel, (metadata.activation_id(), metadata.generation())).await;
    eprintln!(
        "Remap DNS was stopped; ordinary DNS restored; Remap DNS returns when this service starts again"
    );
    Ok(())
}

const fn must_stand_down(phase: ActivationPhase, lifecycle: bool, host_stopping: bool) -> bool {
    matches!(phase, ActivationPhase::Active) && !lifecycle && !host_stopping
}

/// A manager that cannot be asked does not hold back ordinary DNS.
fn host_is_stopping() -> bool {
    SystemdManager::connect()
        .and_then(|manager| manager.host_is_stopping())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use remap_linux::ActivationPhase;

    use super::must_stand_down;

    #[test]
    fn only_a_stop_that_leaves_the_computer_running_restores_ordinary_dns() {
        assert!(must_stand_down(ActivationPhase::Active, false, false));
        assert!(!must_stand_down(ActivationPhase::Active, true, false));
        assert!(!must_stand_down(ActivationPhase::Active, false, true));
        assert!(!must_stand_down(ActivationPhase::Bypassed, false, false));
    }
}
