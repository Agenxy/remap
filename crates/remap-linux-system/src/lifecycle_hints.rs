// SPDX-License-Identifier: GPL-3.0-or-later
//! What the native lifecycle status tells a person to do next.

use remap_linux::ActivationPhase;

use crate::lifecycle_contract::LinkCandidate;

pub(crate) fn link_selection_hint(
    selected: bool,
    recovery_required: bool,
    candidates: &[LinkCandidate],
) -> Option<&'static str> {
    if selected || recovery_required {
        return None;
    }
    let primary_count = candidates
        .iter()
        .filter(|candidate| candidate.selection_state == "supported_primary")
        .count();
    Some(match primary_count {
        0 => {
            "no supported primary interface is available; inspect link candidates and resolver ownership"
        }
        1 => "the only supported primary interface will be selected automatically",
        _ => "select one supported primary interface with REMAP_LINUX_LINK=<index> make install",
    })
}

/// Explains a fallback to ordinary DNS (ADR-0036); it needs no action.
pub(crate) fn bypass_hint(
    activation: Option<&remap_linux::ActivationRecord>,
    recovery_required: bool,
) -> Option<&'static str> {
    (!recovery_required
        && activation.is_some_and(|value| value.phase() == ActivationPhase::Bypassed))
    .then_some(BYPASS_HINT)
}

/// The record does not say what caused the bypass, so the hint names
/// each cause and points at the journal line that does.
pub(crate) const BYPASS_HINT: &str = "ordinary DNS is in effect because Remap DNS was stopped or stopped answering, or the network connection was lost; Remap DNS returns by itself while remap-resolver.service is running, the connection is up and the Remap daemon and its upstream resolvers answer, and the journal of that service says what happened";
