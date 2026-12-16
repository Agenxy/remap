// SPDX-License-Identifier: GPL-3.0-or-later
//! The signed Supgang records a resolver has read, one per peer (ADR-0042).
//!
//! A record is *fresh* for at most [`PEER_CACHE_LIMIT`] after it was read
//! and *usable* until its own signed expiry. Within the fresh window it is
//! served as is. Past it, but still signed, it is served while one refresh
//! runs beside the request, so a slow Supgang never sits in front of a
//! request whose peer was already known. Only a peer with no usable record
//! waits for Supgang, and concurrent requests for it wait on one lookup.
//!
//! Every lookup of Supgang takes a [`Ticket`] when it starts. An answer is
//! applied only if no later lookup of the same peer has already been
//! applied, so a slow lookup cannot bring back a record that a newer answer
//! dropped.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::OwnedMutexGuard;

use crate::peer::{PEER_CACHE_LIMIT, RESOLVE_TIMEOUT};

/// How long a lookup that found Supgang unavailable answers the same for
/// that peer, so concurrent requests for a peer with no record fail
/// together rather than each waiting out [`RESOLVE_TIMEOUT`] in turn.
pub(crate) const UNAVAILABLE_FOR: Duration = Duration::from_secs(2);

/// The longest after a ticket is taken that its answer may still be
/// applied. A lookup is bounded by [`RESOLVE_TIMEOUT`]; this leaves room
/// for a busy runtime. Past it, the answer is dropped, which is what lets
/// a dropped record's marker be pruned after the same time.
const TICKET_LIFETIME: Duration = Duration::from_secs(RESOLVE_TIMEOUT.as_secs() * 2);

/// How a remembered record stands right now.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum Lookup {
    /// Read within the fresh window: serve it.
    Fresh(Arc<[u8]>),
    /// Past the fresh window but still signed: serve it and refresh.
    Stale(Arc<[u8]>),
    /// No record, and Supgang was just found unavailable for this peer:
    /// answer with that rather than asking again.
    Unavailable(Arc<str>),
    /// Nothing usable: ask Supgang before answering.
    Missing,
}

/// The order in which lookups of Supgang started.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ticket {
    number: u64,
    taken: Instant,
}

struct Record {
    output: Arc<[u8]>,
    expires_at: u64,
    read_at: Instant,
    fresh_until: Instant,
}

/// What is known about one peer.
#[derive(Default)]
struct Slot {
    record: Option<Record>,
    /// The latest lookup whose answer was applied, record or not.
    applied: Option<Ticket>,
    /// Supgang was unavailable for this peer until then, and why.
    unavailable: Option<(Instant, Arc<str>)>,
}

impl Slot {
    /// Nothing in it still matters at `now`.
    fn is_spent(&self, now: Instant) -> bool {
        self.record.is_none()
            && self
                .unavailable
                .as_ref()
                .is_none_or(|(until, _message)| *until <= now)
            && self
                .applied
                .is_none_or(|ticket| now.saturating_duration_since(ticket.taken) > TICKET_LIFETIME)
    }
}

type Gates = Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>;

/// Records by peer selector, with the bookkeeping that keeps Supgang to one
/// blocking lookup and one background refresh per peer at a time.
#[derive(Default)]
pub(crate) struct RecordCache {
    slots: Mutex<HashMap<String, Slot>>,
    tickets: AtomicU64,
    refreshing: Mutex<HashSet<String>>,
    gates: Gates,
}

impl RecordCache {
    /// The record for `peer` as of `now` and `unix` (UNIX seconds). Its own
    /// expiry is checked on every lookup, so a record nothing signs any more
    /// is dropped rather than served, whatever the monotonic clock says. A
    /// recent unavailability is reported only when there is no record.
    pub(crate) fn lookup_at(&self, peer: &str, now: Instant, unix: u64) -> Lookup {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(slot) = slots.get_mut(peer) else {
            return Lookup::Missing;
        };
        if slot
            .record
            .as_ref()
            .is_some_and(|record| record.expires_at <= unix)
        {
            slot.record = None;
        }
        let answer = match (&slot.record, &slot.unavailable) {
            (Some(record), _) if now < record.fresh_until => {
                Lookup::Fresh(Arc::clone(&record.output))
            }
            (Some(record), _) => Lookup::Stale(Arc::clone(&record.output)),
            (None, Some((until, message))) if now < *until => {
                Lookup::Unavailable(Arc::clone(message))
            }
            (None, _) => Lookup::Missing,
        };
        if slot.is_spent(now) {
            slots.remove(peer);
        }
        answer
    }

    /// How long ago the record for `peer` was read, if there is one.
    pub(crate) fn age(&self, peer: &str, now: Instant) -> Option<Duration> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let record = slots.get(peer)?.record.as_ref()?;
        Some(now.saturating_duration_since(record.read_at))
    }

    /// A ticket for a lookup of Supgang starting at `now`.
    pub(crate) fn ticket(&self, now: Instant) -> Ticket {
        Ticket {
            number: self.tickets.fetch_add(1, Ordering::Relaxed),
            taken: now,
        }
    }

    /// Remembers a record read at `now`, signed until `expires_at`, by the
    /// lookup that took `ticket`. `false`, and nothing changes, when a later
    /// lookup of the peer has already been applied or the ticket is too old
    /// to say.
    pub(crate) fn remember_at(
        &self,
        peer: &str,
        ticket: Ticket,
        output: Arc<[u8]>,
        expires_at: u64,
        now: Instant,
        unix: u64,
    ) -> bool {
        let signed_for = Duration::from_secs(expires_at.saturating_sub(unix));
        self.apply(peer, ticket, now, |slot| {
            slot.record = Some(Record {
                output,
                expires_at,
                read_at: now,
                fresh_until: now + signed_for.min(PEER_CACHE_LIMIT),
            });
            slot.unavailable = None;
        })
    }

    /// Drops the record for `peer`, when the lookup that took `ticket`
    /// heard Supgang say something that contradicts it. `false`, and
    /// nothing changes, when a later lookup has already been applied.
    pub(crate) fn forget(&self, peer: &str, ticket: Ticket, now: Instant) -> bool {
        self.apply(peer, ticket, now, |slot| slot.record = None)
    }

    /// Records that Supgang could not be asked about `peer` at `now`, so a
    /// lookup without a record answers the same until [`UNAVAILABLE_FOR`]
    /// has passed. A record, if there is one, is untouched and still wins.
    pub(crate) fn mark_unavailable(&self, peer: &str, message: &str, now: Instant) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.retain(|_peer, slot| !slot.is_spent(now));
        slots.entry(peer.to_owned()).or_default().unavailable =
            Some((now + UNAVAILABLE_FOR, Arc::from(message)));
    }

    fn apply(
        &self,
        peer: &str,
        ticket: Ticket,
        now: Instant,
        change: impl FnOnce(&mut Slot),
    ) -> bool {
        if now.saturating_duration_since(ticket.taken) > TICKET_LIFETIME {
            return false;
        }
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.retain(|_peer, slot| !slot.is_spent(now));
        let slot = slots.entry(peer.to_owned()).or_default();
        if slot
            .applied
            .is_some_and(|applied| ticket.number < applied.number)
        {
            return false;
        }
        change(slot);
        slot.applied = Some(ticket);
        true
    }

    /// Claims the one refresh of `peer`; `None` when one is already running.
    /// The claim is released when it is dropped, however its task ends.
    pub(crate) fn claim_refresh(self: &Arc<Self>, peer: &str) -> Option<RefreshClaim> {
        self.refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer.to_owned())
            .then(|| RefreshClaim {
                cache: Arc::clone(self),
                peer: peer.to_owned(),
            })
    }

    /// Waits for the one blocking lookup of `peer` that may run at a time.
    /// The gate is removed when its last holder or waiter lets go, so the
    /// gates kept are only those of peers being looked up now.
    pub(crate) async fn admit(self: &Arc<Self>, peer: &str) -> Admission {
        let gate = {
            let mut gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(gates.entry(peer.to_owned()).or_default())
        };
        let hold = GateHold {
            cache: Arc::clone(self),
            peer: peer.to_owned(),
            gate: Some(Arc::clone(&gate)),
        };
        let admitted = gate.lock_owned().await;
        Admission {
            _admitted: admitted,
            _hold: hold,
        }
    }

    #[cfg(test)]
    pub(crate) fn gate_count(&self) -> usize {
        self.gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The claim on a peer's one background refresh.
pub(crate) struct RefreshClaim {
    cache: Arc<RecordCache>,
    peer: String,
}

impl Drop for RefreshClaim {
    fn drop(&mut self) {
        self.cache
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.peer);
    }
}

/// Admission through a peer's gate. Fields drop in order: the lock is
/// released before the gate is checked for removal.
pub(crate) struct Admission {
    _admitted: OwnedMutexGuard<()>,
    _hold: GateHold,
}

/// One holder of, or waiter on, a peer's gate. The last one to let go
/// removes the gate.
struct GateHold {
    cache: Arc<RecordCache>,
    peer: String,
    gate: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl Drop for GateHold {
    fn drop(&mut self) {
        drop(self.gate.take());
        let mut gates = self
            .cache
            .gates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if gates
            .get(&self.peer)
            .is_some_and(|gate| Arc::strong_count(gate) == 1)
        {
            gates.remove(&self.peer);
        }
    }
}

#[cfg(test)]
#[path = "peer_cache_tests.rs"]
mod tests;
