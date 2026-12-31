// SPDX-License-Identifier: GPL-3.0-or-later
use std::io;
use std::path::PathBuf;

use remap_linux::ActivationPhase;

use crate::install_model::{DirectoryProvenance, Generation, InstallPhase, InstallRecord};
use crate::lifecycle_contract::{Operation, PublicationEffect, StateSnapshot};
use crate::lifecycle_names::{
    phase as phase_name, rollback_step as rollback_step_name, uninstall_step as uninstall_step_name,
};
use crate::lifecycle_recovery::required_service_inactive;
use crate::publications;

pub(crate) fn install(
    operation: Operation,
    generation: &Generation,
    previous: Option<&InstallRecord>,
    publication_count: usize,
) -> Vec<String> {
    let mut effects = vec![
        format!(
            "stage {} immutable root-owned artifacts",
            generation.artifacts.len()
        ),
        format!(
            "{} {publication_count} owned publication paths",
            operation.as_str()
        ),
        runtime_effect(operation).to_owned(),
        format!(
            "activate resolver link {} with exact reversible state",
            generation.link
        ),
        "publish a root-authenticated private upstream plan to remapd".to_owned(),
        service_rights(&generation.account, sees_home(&generation.account)),
    ];
    if operation == Operation::Install {
        let mut directories = generation
            .public_directories
            .iter()
            .filter(|directory| directory.provenance == DirectoryProvenance::CreatedByRemap)
            .map(|directory| PathBuf::from(&directory.path))
            .collect::<Vec<_>>();
        directories.sort_by_key(|path| (path.components().count(), path.clone()));
        effects.extend(
            directories
                .into_iter()
                .map(|path| format!("create owned public directory {}", path.display())),
        );
    }
    if previous.and_then(|value| value.previous.as_ref()).is_some() {
        effects.push("prune the oldest verified immutable generation".to_owned());
    }
    effects
}

pub(crate) fn update_publications(
    previous: &Generation,
    current: &Generation,
    previous_id: Option<&str>,
    current_id: &str,
) -> Vec<PublicationEffect> {
    let mut effects = Vec::new();
    for (action, changes) in [
        (
            "create",
            publications::public_link_additions(previous, current),
        ),
        (
            "remove",
            publications::public_link_removals(previous, current),
        ),
    ] {
        effects.extend(changes.into_iter().map(|(path, _target)| {
            PublicationEffect {
                action,
                path: path.to_string_lossy().into_owned(),
                // A created path has no previous owner, and a removed
                // one no next owner; the installer refuses either claim.
                previous_generation_id: (action == "remove")
                    .then(|| previous_id.map(str::to_owned))
                    .flatten(),
                next_generation_id: (action == "create").then(|| current_id.to_owned()),
            }
        }));
    }
    effects.sort_by(|left, right| left.path.cmp(&right.path));
    effects
}

/// What the service account may do, as the owner approves it.
fn service_rights(account: &str, sees_home: bool) -> String {
    let home = if sees_home {
        "able to read that account's home directory and to listen"
    } else {
        "able to listen"
    };
    format!("run remapd as {account}, {home} on ports below 1024")
}

fn sees_home(account: &str) -> bool {
    nix::unistd::User::from_name(account)
        .ok()
        .flatten()
        .is_some_and(|user| remap_linux::service_sees_home(&user.dir))
}

const fn runtime_effect(operation: Operation) -> &'static str {
    match operation {
        Operation::Install => {
            "publish and start three socket units, remapd, and the resolver supervisor"
        }
        Operation::Update => {
            "quiesce the owned runtime, stop and reserve three listeners, then start the updated socket units, remapd, and resolver supervisor"
        }
        Operation::Uninstall | Operation::Recover => {
            "reject an invalid install lifecycle effect operation"
        }
    }
}

pub(crate) fn uninstall(
    record: &InstallRecord,
    publication_count: usize,
) -> io::Result<Vec<String>> {
    let generation_count = usize::from(record.previous.is_some()) + 1;
    let mut effects = vec![
        format!(
            "restore exact prior resolver state for link {}",
            record.current.link
        ),
        "stop the owned runtime and remove five unit definitions and five target-wants links"
            .to_owned(),
        format!("remove {publication_count} exact owned publication paths"),
        format!("remove {generation_count} verified immutable generations"),
        "remove empty root-owned Remap state directories".to_owned(),
    ];
    effects.extend(
        publications::removable_public_directories(&record.current)?
            .into_iter()
            .map(|path| format!("remove owned public directory {}", path.display())),
    );
    Ok(effects)
}

pub(crate) fn recovery(record: Option<&InstallRecord>, snapshot: &StateSnapshot) -> Vec<String> {
    let mut effects = transaction_recovery(record, snapshot);
    for residue in &snapshot.bootstrap_residues {
        if let Some(helper) = &residue.helper {
            effects.push(format!("remove verified bootstrap helper {}", helper.path));
        }
        effects.push(format!(
            "remove verified bootstrap directory {}",
            residue.directory.path
        ));
    }
    if let Some(residue) = &snapshot.state_residue {
        if record.is_some() && residue.requires_resolver_quiescence() {
            effects.push("stop the owned resolver unit while removing resolver state".to_owned());
            effects.push("restart and verify the owned resolver unit".to_owned());
        }
        effects.push(format!(
            "remove verified interrupted lifecycle state from {}",
            residue.directory()
        ));
    }
    effects
}

fn transaction_recovery(record: Option<&InstallRecord>, snapshot: &StateSnapshot) -> Vec<String> {
    let Some(value) = record else {
        return if snapshot.activation_phase.is_some() {
            vec![
                "restore orphaned exact prior resolver state".to_owned(),
                "remove the verified orphaned activation record".to_owned(),
            ]
        } else {
            Vec::new()
        };
    };
    match value.phase {
        InstallPhase::Staging | InstallPhase::Staged | InstallPhase::Published => vec![format!(
            "roll back interrupted {} generation {}",
            phase_name(value.phase),
            value.current.id
        )],
        InstallPhase::RollingBack(step) => vec![format!(
            "resume verified rollback at next effect {}",
            rollback_step_name(step)
        )],
        InstallPhase::Pruning => vec![format!(
            "finish pruning and activate accepted generation {}",
            value.current.id
        )],
        InstallPhase::Uninstalling(step) => vec![format!(
            "resume verified uninstall at next effect {}",
            uninstall_step_name(step)
        )],
        InstallPhase::Active if active_runtime_requires_recovery(snapshot) => vec![
            format!(
                "recover exact resolver ownership for link {}",
                value.current.link
            ),
            "restart and verify only the owned daemon, socket, and resolver units".to_owned(),
        ],
        InstallPhase::Active => Vec::new(),
    }
}

fn active_runtime_requires_recovery(snapshot: &StateSnapshot) -> bool {
    required_service_inactive(&snapshot.services)
        || !snapshot.activation_state_valid
        || !snapshot.daemon_plan_valid
        || !snapshot
            .activation_phase
            .is_some_and(ActivationPhase::is_settled)
}

#[cfg(test)]
mod tests {
    use crate::install_model::tests::generation;
    use crate::lifecycle_contract::Operation;

    #[test]
    fn the_preview_says_whether_the_service_reads_a_home() {
        assert_eq!(
            super::service_rights("ada", true),
            "run remapd as ada, able to read that account's home directory and to listen on ports below 1024"
        );
        assert_eq!(
            super::service_rights("remap", false),
            "run remapd as remap, able to listen on ports below 1024"
        );
    }

    /// The installer refuses a created path that names a previous owner, and
    /// a removed one that names a next owner. An update that added a manual
    /// page was refused by exactly that rule.
    #[test]
    fn an_update_gives_each_changed_path_one_owner() {
        let previous = generation(1);
        let mut current = generation(2);
        current.artifacts[0].relative_path = "remap".to_owned();
        for (from, to, action) in [
            (&previous, &current, "create"),
            (&current, &previous, "remove"),
        ] {
            let changes = super::update_publications(from, to, Some("old"), "new");
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].action, action);
            let creates = action == "create";
            assert_eq!(
                changes[0].previous_generation_id.as_deref(),
                (!creates).then_some("old")
            );
            assert_eq!(
                changes[0].next_generation_id.as_deref(),
                creates.then_some("new")
            );
        }
    }

    #[test]
    fn install_and_update_disclose_distinct_runtime_effects() {
        assert_ne!(
            super::runtime_effect(Operation::Install),
            super::runtime_effect(Operation::Update)
        );
        assert!(super::runtime_effect(Operation::Update).contains("stop and reserve three"));
    }
}
