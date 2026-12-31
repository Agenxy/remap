// SPDX-License-Identifier: GPL-3.0-or-later
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::channel::SystemChannel;
use crate::native_transaction::{NativeResolverTransaction, NativeStartupObservation};
use crate::resolver_events::{ResolverEvent, connect_monitor, next_event};
use crate::resolver_fallback::{
    Supervised, bypass_if_disconnected, bypass_if_unanswered, bypass_unreachable,
    reconcile_bypassed, startup_bypass,
};
use crate::resolver_generation::timestamp_after;
use crate::resolver_stability::{
    ObservationStability, SteadyObservation, deadline_reached as steady_deadline_reached,
    evaluate_steady_observation, seeded as seeded_steady_stability,
};
use crate::resolver_upstreams::upstreams;
use crate::resolver_worker::{
    BoundedWorker, EffectCall, SettledCall, call_effect_with_shutdown, call_with_shutdown_settled,
    connect_when_ready, load as worker_load, platform_error,
    rebase_comparison as worker_rebase_comparison, shutdown_receiver,
    startup_observation as worker_startup_observation, startup_stopped,
};
use nix::unistd::Uid;
use remap_linux::{
    ActivationPhase, ActivationRecord, LinkIndex, LinkState, RecordMetadata, RootRecordStore,
};
use remap_protocol::{SystemCommand, SystemResult};
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);
const EVENT_MONITOR_RECONNECT_INTERVAL: Duration = Duration::from_secs(30);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const STARTUP_RETRY: Duration = Duration::from_millis(50);
const STABILITY_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const STEADY_STABILITY_INTERVAL: Duration = Duration::from_millis(25);
pub(crate) const STEADY_STABILITY_TIMEOUT: Duration = Duration::from_millis(150);
pub(crate) const NATIVE_EFFECT_CALL_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const NATIVE_MANAGER_STABILITY_TIMEOUT: &str =
    "the native resolver manager did not reach stable configured state";
#[derive(Debug, Clone)]
pub(crate) struct SupervisorConfig {
    pub(crate) link: LinkIndex,
    pub(crate) interface_name: Option<String>,
    pub(crate) manager: Option<remap_linux::ResolverLinkManager>,
    pub(crate) owner_uid: u32,
    pub(crate) daemon_uid: u32,
    pub(crate) record_directory: PathBuf,
    pub(crate) system_socket: PathBuf,
}

pub(crate) fn activation_manager(
    manager: &remap_linux::ResolverManagerRecord,
) -> Option<remap_linux::ResolverLinkManager> {
    match manager {
        remap_linux::ResolverManagerRecord::Systemd => None,
        remap_linux::ResolverManagerRecord::SystemdResolved(_) => {
            Some(remap_linux::ResolverLinkManager::SystemdResolved)
        }
        remap_linux::ResolverManagerRecord::SystemdNetworkd(_) => {
            Some(remap_linux::ResolverLinkManager::SystemdNetworkd)
        }
        remap_linux::ResolverManagerRecord::NetworkManager(_) => {
            Some(remap_linux::ResolverLinkManager::NetworkManager)
        }
    }
}

pub(crate) async fn serve(config: SupervisorConfig) -> io::Result<()> {
    require_root()?;
    let mut shutdown = shutdown_receiver()?;
    let activation_creation_allowed = crate::runtime_authority::activation_creation_allowed()?;
    let startup_worker = BoundedWorker::new(config.clone())?;
    let initialized =
        match initialize_with_worker(&startup_worker, activation_creation_allowed, &mut shutdown)
            .await
        {
            Ok(SupervisorStartup::Running(initialized)) => initialized,
            Ok(SupervisorStartup::Stopped(initialized)) => {
                drop(initialized);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
    drop(startup_worker);
    let channel = SystemChannel::new(config.system_socket.clone(), config.daemon_uid);
    let mut supervised = Supervised::new(initialized.record, initialized.resolver_upstreams);
    let transaction = BoundedWorker::new(initialized.transaction)?;
    let mut events = connect_monitor(config.link, config.manager).await;
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut event_reconnect = tokio::time::interval_at(
        tokio::time::Instant::now() + EVENT_MONITOR_RECONNECT_INTERVAL,
        EVENT_MONITOR_RECONNECT_INTERVAL,
    );
    event_reconnect.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let reconcile = tokio::select! {
            _instant = ticker.tick() => true,
            event = next_event(&mut events) => {
                match event {
                    Ok(ResolverEvent::Changed) => true,
                    Ok(ResolverEvent::StreamUnavailable) => {
                        eprintln!("the native resolver event stream is unavailable; periodic reconciliation remains active");
                        events = None;
                        false
                    }
                    Err(_error) => {
                        eprintln!("the native resolver event monitor stopped; periodic reconciliation remains active");
                        events = None;
                        false
                    }
                }
            }
            _instant = event_reconnect.tick() => {
                if events.is_none() {
                    events = connect_monitor(config.link, config.manager).await;
                }
                false
            }
            result = shutdown.changed() => {
                result.map_err(|_error| io::Error::other("the supervisor shutdown monitor stopped"))?;
                return Ok(());
            }
        };
        if !reconcile {
            continue;
        }
        let reconciled = if supervised.is_bypassed() {
            reconcile_bypassed(&transaction, &channel, &mut supervised, &mut shutdown).await
        } else {
            reconcile_active(&transaction, &channel, &mut supervised, &mut shutdown).await
        };
        match reconciled {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

async fn initialize_with_worker(
    worker: &BoundedWorker<SupervisorConfig>,
    activation_creation_allowed: bool,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<SupervisorStartup> {
    let worker_shutdown = shutdown.clone();
    match call_with_shutdown_settled(
        worker.call_settled(move |config| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(initialize_supervisor(
                config,
                activation_creation_allowed,
                worker_shutdown,
            ))
        }),
        shutdown,
    )
    .await?
    {
        SettledCall::Completed(result) => result.map(SupervisorStartup::Running),
        SettledCall::Stopped(Ok(initialized)) => Ok(SupervisorStartup::Stopped(Some(initialized))),
        SettledCall::Stopped(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
            Ok(SupervisorStartup::Stopped(None))
        }
        SettledCall::Stopped(Err(error)) => Err(error),
    }
}

async fn initialize_supervisor(
    config: &SupervisorConfig,
    activation_creation_allowed: bool,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> io::Result<InitializedSupervisor> {
    let channel = SystemChannel::new(config.system_socket.clone(), config.daemon_uid);
    let channel_ready = tokio::select! {
        biased;
        result = shutdown.changed() => {
            result.map_err(|_error| io::Error::other("the supervisor shutdown monitor stopped"))?;
            return Err(startup_stopped());
        }
        result = wait_for_channel(&channel) => result,
    };
    // An installer creating ownership needs a daemon that answers; it never
    // starts Remap DNS over one that does not.
    if activation_creation_allowed && let Err(error) = channel_ready {
        return Err(error);
    }
    let mut session =
        activate_or_recover(config, activation_creation_allowed, &mut shutdown).await?;
    let resolver_upstreams = match upstreams(&session.record) {
        Ok(upstreams) => upstreams,
        Err(error) => {
            return startup_failure(session.transaction, session.provenance, true, error).await;
        }
    };
    // A bypassed record has no plan to publish; the steady loop re-arms it.
    if session.record.phase() == ActivationPhase::Active {
        let published = match channel_ready {
            Ok(()) => publish_if_needed(&channel, &session.record, resolver_upstreams.clone())
                .await
                .map(|_latest| ()),
            Err(error) => Err(PublishFailure::unreachable(error, true)),
        };
        match published {
            Ok(()) => {}
            Err(failure)
                if failure.unreachable && session.provenance == ActivationProvenance::Recovered =>
            {
                bypass_at_startup(&mut session, config.link, failure.error).await?;
            }
            Err(failure) => {
                return startup_failure(
                    session.transaction,
                    session.provenance,
                    failure.rollback_safe,
                    failure.error,
                )
                .await;
            }
        }
    }
    Ok(InitializedSupervisor {
        record: session.record,
        transaction: session.transaction,
        resolver_upstreams,
    })
}

/// A recovered activation whose daemon does not answer restores ordinary
/// DNS instead of leaving the link on loopback (ADR-0036). When the link no
/// longer holds exactly Remap's state, nothing is written and the supervisor
/// fails as before.
async fn bypass_at_startup(
    session: &mut ActivationSession,
    link: LinkIndex,
    unreachable: io::Error,
) -> io::Result<()> {
    let Ok(observation) = wait_for_stable_observation(&mut session.transaction, link).await else {
        return Err(unreachable);
    };
    match startup_bypass(&mut session.transaction, &session.record, &observation) {
        Ok(record) => {
            session.record = record;
            Ok(())
        }
        Err(error) if error.kind() == remap_linux::LinuxErrorKind::OwnershipConflict => {
            Err(unreachable)
        }
        Err(error) => Err(platform_error(error)),
    }
}

async fn reconcile_active(
    transaction: &BoundedWorker<NativeResolverTransaction>,
    channel: &SystemChannel,
    supervised: &mut Supervised,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    if bypass_if_disconnected(transaction, channel, supervised, shutdown).await? {
        return Ok(());
    }
    let Supervised {
        record,
        upstreams: resolver_upstreams,
        ..
    } = supervised;
    let mut stopped_after_rebase = false;
    if let Some(observed) =
        worker_startup_observation(transaction, record.owned().link(), shutdown).await?
    {
        let requires_rebase =
            worker_rebase_comparison(transaction, record, &observed, shutdown).await?;
        if requires_rebase == Some(true)
            && let Some(observed) =
                wait_for_steady_rebase_observation(transaction, record, observed, shutdown).await?
        {
            let rebased = worker_rebase_after_observation(transaction, &observed, shutdown).await?;
            stopped_after_rebase = matches!(rebased, SettledCall::Stopped(_));
            *record = match rebased {
                SettledCall::Completed(record) | SettledCall::Stopped(record) => record,
            };
            *resolver_upstreams = upstreams(record)?;
        }
    }
    let latest = match publish_if_needed(channel, record, resolver_upstreams.clone()).await {
        Ok(latest) => latest,
        Err(failure) if failure.unreachable && !stopped_after_rebase => {
            return bypass_unreachable(transaction, channel, supervised, failure.error, shutdown)
                .await;
        }
        Err(failure) => return Err(failure.error),
    };
    if stopped_after_rebase {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "resolver supervision was stopped after rebase settlement",
        ));
    }
    let Some(loaded) = worker_load(transaction, shutdown).await? else {
        return Ok(());
    };
    if loaded.as_ref() != Some(&*record) {
        return Err(conflict(
            "resolver activation record changed while supervised",
        ));
    }
    bypass_if_unanswered(transaction, channel, supervised, &latest, shutdown).await
}

async fn wait_for_steady_rebase_observation(
    transaction: &BoundedWorker<NativeResolverTransaction>,
    record: &ActivationRecord,
    initial: NativeStartupObservation,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<Option<NativeStartupObservation>> {
    let deadline = tokio::time::Instant::now() + STEADY_STABILITY_TIMEOUT;
    let mut stability = seeded_steady_stability(initial);
    loop {
        if steady_deadline_reached(tokio::time::Instant::now(), deadline) {
            return Ok(None);
        }
        tokio::time::sleep(STEADY_STABILITY_INTERVAL).await;
        let observed =
            worker_startup_observation(transaction, record.owned().link(), shutdown).await?;
        let requires_rebase = match observed.as_ref() {
            Some(observed) => {
                worker_rebase_comparison(transaction, record, observed, shutdown).await?
            }
            None => None,
        };
        if steady_deadline_reached(tokio::time::Instant::now(), deadline) {
            return Ok(None);
        }
        let Some(requires_rebase) = requires_rebase else {
            stability.reset();
            continue;
        };
        match evaluate_steady_observation(&mut stability, observed, requires_rebase) {
            SteadyObservation::Cancelled => return Ok(None),
            SteadyObservation::Pending => {}
            SteadyObservation::Stable(observed) => return Ok(Some(observed)),
        }
    }
}

async fn startup_failure<T>(
    mut transaction: NativeResolverTransaction,
    provenance: ActivationProvenance,
    rollback_safe: bool,
    error: io::Error,
) -> io::Result<T> {
    if provenance == ActivationProvenance::New && rollback_safe {
        let record = transaction
            .load()
            .map_err(platform_error)?
            .ok_or_else(|| conflict("new resolver activation disappeared before rollback"))?;
        deactivate_transaction(&mut transaction, record.owned().link()).await?;
    }
    Err(error)
}

async fn wait_for_channel(channel: &SystemChannel) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + STARTUP_TIMEOUT;
    loop {
        if channel
            .exchange(SystemCommand::ResolverHealth)
            .await
            .is_ok()
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the private daemon resolver channel did not become ready",
            ));
        }
        tokio::time::sleep(STARTUP_RETRY).await;
    }
}

pub(crate) async fn deactivate(config: &SupervisorConfig) -> io::Result<()> {
    require_root()?;
    let mut transaction = NativeResolverTransaction::connect(config)?;
    deactivate_transaction(&mut transaction, config.link).await
}

pub(crate) async fn deactivate_with_store(
    config: &SupervisorConfig,
    store: RootRecordStore,
) -> io::Result<()> {
    require_root()?;
    let mut transaction = NativeResolverTransaction::connect_with_store(config, store)?;
    deactivate_transaction(&mut transaction, config.link).await
}

pub(crate) async fn converge_owned_with_store(
    config: &SupervisorConfig,
    store: RootRecordStore,
) -> io::Result<RootRecordStore> {
    require_root()?;
    let mut transaction = NativeResolverTransaction::connect_with_store(config, store)?;
    let mut stabilized = stabilize_active(&mut transaction, config.link).await?;
    if let Some(Stabilized::Bypassed(record)) = &stabilized {
        // The generation a rollback restores cannot read a bypassed record,
        // so Remap DNS is re-armed from a fresh capture first (ADR-0036).
        let observation = wait_for_stable_observation(&mut transaction, config.link).await?;
        let (generation, created) = timestamp_after(Some(record.metadata().generation()))?;
        transaction
            .rearm_observed(generation, created, &observation)
            .map_err(platform_error)?;
        stabilized = stabilize_active(&mut transaction, config.link).await?;
    }
    let Some(Stabilized::Active(_record, observation)) = stabilized else {
        return Err(conflict(
            "the update rollback has no resolver activation to converge",
        ));
    };
    // The generation a rollback restores may predate the re-arm period, and
    // its helper rejects a record that carries one (ADR-0036).
    let record = transaction.forget_fallback().map_err(platform_error)?;
    if record.phase() != ActivationPhase::Active
        || record.owned().link() != config.link
        || transaction
            .observation_requires_rebase(&record, &observation)
            .map_err(platform_error)?
    {
        return Err(conflict(
            "the update rollback could not converge exact resolver ownership",
        ));
    }
    Ok(transaction.into_store())
}

async fn deactivate_transaction(
    transaction: &mut NativeResolverTransaction,
    link: LinkIndex,
) -> io::Result<()> {
    match stabilize_active(transaction, link).await? {
        None => Ok(()),
        Some(Stabilized::Bypassed(_record)) => {
            transaction.release_bypassed().map_err(platform_error)
        }
        Some(Stabilized::Active(_record, observation)) => transaction
            .deactivate_observed(&observation)
            .map_err(platform_error),
    }
}

/// A record at rest: Remap's owned state is exact on a stable link, or
/// ordinary DNS is in effect and Remap owns nothing on the link.
#[derive(Debug)]
enum Stabilized {
    Active(ActivationRecord, NativeStartupObservation),
    Bypassed(ActivationRecord),
}

async fn stabilize_active(
    transaction: &mut NativeResolverTransaction,
    link: LinkIndex,
) -> io::Result<Option<Stabilized>> {
    let deadline = tokio::time::Instant::now() + STARTUP_TIMEOUT;
    loop {
        let Some(record) = transaction.load().map_err(platform_error)? else {
            return Ok(None);
        };
        if record.phase() == ActivationPhase::Bypassed {
            return Ok(Some(Stabilized::Bypassed(record)));
        }
        if record.phase() != ActivationPhase::Active {
            match transaction.recover().map_err(platform_error)? {
                Some(_record) => continue,
                None => return Ok(None),
            }
        }
        let observation = wait_for_stable_observation_until(transaction, link, deadline).await?;
        if transaction
            .observation_requires_rebase(&record, &observation)
            .map_err(platform_error)?
        {
            rebase_after_observation(transaction, &observation)?;
            continue;
        }
        return Ok(Some(Stabilized::Active(record, observation)));
    }
}

async fn activate_or_recover(
    config: &SupervisorConfig,
    activation_creation_allowed: bool,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<ActivationSession> {
    let mut transaction = tokio::select! {
        biased;
        result = shutdown.changed() => {
            result.map_err(|_error| io::Error::other("the supervisor shutdown monitor stopped"))?;
            return Err(startup_stopped());
        }
        result = connect_when_ready(
            config,
            STARTUP_TIMEOUT,
            STARTUP_RETRY,
            NATIVE_MANAGER_STABILITY_TIMEOUT,
        ) => result?,
    };
    let loaded = transaction.load().map_err(platform_error)?;
    let needs_stable_observation = loaded
        .as_ref()
        .is_some_and(|record| record.phase() == ActivationPhase::Active)
        || loaded.is_none() && activation_creation_allowed;
    let stable_observation = if needs_stable_observation {
        Some(tokio::select! {
            biased;
            result = shutdown.changed() => {
                result.map_err(|_error| io::Error::other("the supervisor shutdown monitor stopped"))?;
                return Err(startup_stopped());
            }
            result = wait_for_stable_observation(&mut transaction, config.link) => result?,
        })
    } else {
        None
    };
    require_startup_running(shutdown)?;
    if let (Some(record), Some(observed)) = (loaded.as_ref(), stable_observation.as_ref())
        && record.phase() == ActivationPhase::Active
        && transaction
            .observation_requires_rebase(record, observed)
            .map_err(platform_error)?
    {
        return Ok(ActivationSession {
            record: rebase_after_observation(&mut transaction, observed)?,
            transaction,
            provenance: ActivationProvenance::Recovered,
        });
    }
    let recovered = transaction.recover();
    let (record, provenance) = match recovered {
        Ok(Some(record)) => (record, ActivationProvenance::Recovered),
        Ok(None) if activation_creation_allowed => {
            require_startup_running(shutdown)?;
            let observed = stable_observation.as_ref().ok_or_else(|| {
                conflict("new resolver ownership has no stable native-manager observation")
            })?;
            match transaction.activate_observed(
                metadata(config.owner_uid)?,
                LinkState::remap_loopback(config.link).map_err(platform_error)?,
                observed,
            ) {
                Ok(record) => (record, ActivationProvenance::New),
                Err(error) => return abort_failed_activation(transaction, error),
            }
        }
        Ok(None) => {
            return Err(conflict(
                "the durable lifecycle phase does not authorize new resolver ownership",
            ));
        }
        Err(error)
            if abort_keeps_authority(
                activation_creation_allowed,
                loaded
                    .as_ref()
                    .and_then(ActivationRecord::rearm_after_healthy),
            ) =>
        {
            return abort_failed_activation(transaction, error);
        }
        Err(error) => return Err(platform_error(error)),
    };
    if !record.phase().is_settled() || record.owned().link() != config.link {
        return Err(conflict(
            "resolver activation does not match the configured link",
        ));
    }
    Ok(ActivationSession {
        record,
        transaction,
        provenance,
    })
}

async fn wait_for_stable_observation(
    transaction: &mut NativeResolverTransaction,
    link: LinkIndex,
) -> io::Result<NativeStartupObservation> {
    let deadline = tokio::time::Instant::now() + STARTUP_TIMEOUT;
    wait_for_stable_observation_until(transaction, link, deadline).await
}

async fn wait_for_stable_observation_until(
    transaction: &mut NativeResolverTransaction,
    link: LinkIndex,
    deadline: tokio::time::Instant,
) -> io::Result<NativeStartupObservation> {
    let mut stability = ObservationStability::default();
    loop {
        match transaction.startup_observation(link) {
            Err(error) if error.kind() == remap_linux::LinuxErrorKind::ResolverUnavailable => {
                stability.reset();
            }
            Err(error) => return Err(platform_error(error)),
            Ok(Some(observed)) if stability.observe(observed.clone()) => return Ok(observed),
            Ok(Some(_observed)) => {}
            Ok(None) => stability.reset(),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                NATIVE_MANAGER_STABILITY_TIMEOUT,
            ));
        }
        tokio::time::sleep(STABILITY_INTERVAL).await;
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ActivationProvenance {
    New,
    Recovered,
}

#[derive(Debug)]
struct ActivationSession {
    record: ActivationRecord,
    transaction: NativeResolverTransaction,
    provenance: ActivationProvenance,
}

#[derive(Debug)]
struct InitializedSupervisor {
    record: ActivationRecord,
    transaction: NativeResolverTransaction,
    resolver_upstreams: Vec<SocketAddr>,
}

#[derive(Debug)]
enum SupervisorStartup {
    Running(InitializedSupervisor),
    Stopped(Option<InitializedSupervisor>),
}

/// Whether undoing an interrupted change leaves an activation that can start
/// again. Undoing one that never bypassed forgets it, which only the installer
/// creating it may do; an installed Remap keeps the record and tries again.
const fn abort_keeps_authority(creating: bool, rearm_after: Option<Duration>) -> bool {
    creating || rearm_after.is_some()
}

fn abort_failed_activation(
    mut transaction: NativeResolverTransaction,
    activation_error: remap_linux::LinuxError,
) -> io::Result<ActivationSession> {
    transaction.abort_activation().map_err(platform_error)?;
    Err(platform_error(activation_error))
}

/// Publishes the record's plan unless the daemon already holds it, and
/// returns the daemon's latest result, which carries its upstream verdict.
pub(crate) async fn publish_if_needed(
    channel: &SystemChannel,
    record: &ActivationRecord,
    upstreams: Vec<SocketAddr>,
) -> Result<SystemResult, PublishFailure> {
    let health = channel
        .exchange(SystemCommand::ResolverHealth)
        .await
        .map_err(|error| PublishFailure::unreachable(error, true))?;
    let activation_id = record.metadata().activation_id();
    let generation = record.metadata().generation();
    let bound = (health.activation_id, health.active_generation);
    let publish = match bound {
        (None, None) => true,
        (Some(active), Some(current)) => active == activation_id && current < generation,
        _ => false,
    };
    match bound {
        (Some(active), Some(current)) if active == activation_id && current == generation => {
            Ok(health)
        }
        _ if publish => {
            let published = match channel
                .exchange(SystemCommand::PublishResolverPlan {
                    activation_id,
                    generation,
                    upstreams,
                })
                .await
            {
                Ok(published) => published,
                Err(error) => {
                    return resolve_ambiguous_publish(channel, activation_id, generation, error)
                        .await;
                }
            };
            match plan_state(&published, activation_id, generation) {
                PlanState::Exact => Ok(published),
                PlanState::Empty => Err(PublishFailure::safe(invalid_data(
                    "daemon did not commit the resolver plan",
                ))),
                PlanState::Other => Err(PublishFailure::ambiguous(conflict(
                    "daemon resolver ownership changed during publication",
                ))),
            }
        }
        _ => Err(PublishFailure::ambiguous(conflict(
            "daemon resolver ownership differs from the activation record",
        ))),
    }
}

async fn resolve_ambiguous_publish(
    channel: &SystemChannel,
    activation_id: Uuid,
    generation: u64,
    exchange_error: io::Error,
) -> Result<SystemResult, PublishFailure> {
    let health = match channel.exchange(SystemCommand::ResolverHealth).await {
        Ok(health) => health,
        Err(_health_error) => return Err(PublishFailure::unreachable(exchange_error, false)),
    };
    match plan_state(&health, activation_id, generation) {
        PlanState::Exact => Ok(health),
        PlanState::Empty => Err(PublishFailure::safe(exchange_error)),
        PlanState::Other => Err(PublishFailure::ambiguous(conflict(
            "daemon resolver ownership is ambiguous after publication",
        ))),
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum PlanState {
    Empty,
    Exact,
    Other,
}

fn plan_state(result: &SystemResult, activation_id: Uuid, generation: u64) -> PlanState {
    match (result.activation_id, result.active_generation) {
        (None, None) => PlanState::Empty,
        (Some(active), Some(current)) if active == activation_id && current == generation => {
            PlanState::Exact
        }
        _ => PlanState::Other,
    }
}

#[derive(Debug)]
pub(crate) struct PublishFailure {
    pub(crate) error: io::Error,
    rollback_safe: bool,
    /// The daemon did not answer its channel at the end of the attempt, so
    /// ordinary DNS is the safe state (ADR-0036).
    pub(crate) unreachable: bool,
}

impl PublishFailure {
    const fn safe(error: io::Error) -> Self {
        Self {
            error,
            rollback_safe: true,
            unreachable: false,
        }
    }

    const fn ambiguous(error: io::Error) -> Self {
        Self {
            error,
            rollback_safe: false,
            unreachable: false,
        }
    }

    const fn unreachable(error: io::Error, rollback_safe: bool) -> Self {
        Self {
            error,
            rollback_safe,
            unreachable: true,
        }
    }
}

fn metadata(owner_uid: u32) -> io::Result<RecordMetadata> {
    let (generation, created) = timestamp_after(None)?;
    RecordMetadata::new(Uuid::new_v4(), generation, owner_uid, created).map_err(platform_error)
}

fn rebase_after_observation(
    transaction: &mut NativeResolverTransaction,
    observed: &NativeStartupObservation,
) -> io::Result<ActivationRecord> {
    let current = transaction
        .load()
        .map_err(platform_error)?
        .ok_or_else(|| conflict("resolver rebase has no durable current generation"))?;
    let (generation, created) = timestamp_after(Some(current.metadata().generation()))?;
    transaction
        .rebase_observed(generation, created, observed)
        .map_err(platform_error)
}

async fn worker_rebase_after_observation(
    transaction: &BoundedWorker<NativeResolverTransaction>,
    observed: &NativeStartupObservation,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<SettledCall<ActivationRecord>> {
    let observed = observed.clone();
    let dispatched = transaction
        .dispatch_effect(
            move |transaction| {
                let current = transaction
                    .load()
                    .map_err(platform_error)?
                    .ok_or_else(|| conflict("resolver rebase has no durable current generation"))?;
                let (generation, created) = timestamp_after(Some(current.metadata().generation()))?;
                transaction
                    .rebase_observed(generation, created, &observed)
                    .map_err(platform_error)
            },
            shutdown,
        )
        .await?;
    match call_effect_with_shutdown(dispatched.settle(), NATIVE_EFFECT_CALL_TIMEOUT, shutdown)
        .await?
    {
        EffectCall::Completed(result) => result.map(SettledCall::Completed),
        EffectCall::Stopped(result) => result.map(SettledCall::Stopped),
        EffectCall::TimedOut => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the native resolver rebase has an unknown bounded outcome",
        )),
    }
}

fn require_root() -> io::Result<()> {
    if Uid::effective().is_root() {
        Ok(())
    } else {
        Err(permission_denied(
            "the Linux resolver supervisor requires root",
        ))
    }
}

fn conflict(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, message)
}

fn require_startup_running(shutdown: &tokio::sync::watch::Receiver<bool>) -> io::Result<()> {
    if *shutdown.borrow() {
        Err(startup_stopped())
    } else {
        Ok(())
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn permission_denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
#[path = "supervisor_tests.rs"]
mod tests;
