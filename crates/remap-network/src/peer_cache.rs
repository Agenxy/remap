// SPDX-License-Identifier: GPL-3.0-or-later
//! The signed Supgang records a resolver has read, one per peer (ADR-0042).
//!
//! A record is *fresh* for at most [`PEER_CACHE_LIMIT`] after it was read
//! and *usable* until its own signed expiry. Within the fresh window it is
//! served as is. Past it, but still signed, it is served while one refresh
//! runs beside the request, so a slow Supgang never sits in front of a
//! request whose peer was already known. Only a peer with no usable record
//! waits for Supgang, and concurrent requests for it wait on one lookup.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::peer::PEER_CACHE_LIMIT;

/// How a remembered record stands right now.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum Lookup {
    /// Read within the fresh window: serve it.
    Fresh(Arc<[u8]>),
    /// Past the fresh window but still signed: serve it and refresh.
    Stale(Arc<[u8]>),
    /// Nothing usable: ask Supgang before answering.
    Missing,
}

struct Record {
    output: Arc<[u8]>,
    expires_at: u64,
    fresh_until: Instant,
}

/// Records by peer selector, with the bookkeeping that keeps Supgang to one
/// lookup per peer at a time.
#[derive(Default)]
pub(crate) struct RecordCache {
    records: Mutex<HashMap<String, Record>>,
    refreshing: Mutex<HashSet<String>>,
    gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl RecordCache {
    /// The record for `peer` as of `now` and `unix` (UNIX seconds). Its own
    /// expiry is checked on every lookup, so a record nothing signs any more
    /// is dropped rather than served, whatever the monotonic clock says.
    pub(crate) fn lookup_at(&self, peer: &str, now: Instant, unix: u64) -> Lookup {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(record) = records.get(peer) else {
            return Lookup::Missing;
        };
        if record.expires_at <= unix {
            records.remove(peer);
            return Lookup::Missing;
        }
        if now < record.fresh_until {
            Lookup::Fresh(Arc::clone(&record.output))
        } else {
            Lookup::Stale(Arc::clone(&record.output))
        }
    }

    /// Remembers a record read at `now`, signed until `expires_at`.
    pub(crate) fn remember_at(
        &self,
        peer: &str,
        output: Arc<[u8]>,
        expires_at: u64,
        now: Instant,
        unix: u64,
    ) {
        let signed_for = Duration::from_secs(expires_at.saturating_sub(unix));
        let record = Record {
            output,
            expires_at,
            fresh_until: now + signed_for.min(PEER_CACHE_LIMIT),
        };
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer.to_owned(), record);
    }

    /// Drops the record for `peer`, when Supgang has said something that
    /// contradicts it.
    pub(crate) fn forget(&self, peer: &str) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(peer);
    }

    /// Claims the one refresh of `peer`; `false` when one is already running.
    pub(crate) fn begin_refresh(&self, peer: &str) -> bool {
        self.refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer.to_owned())
    }

    /// Releases the refresh claimed by [`Self::begin_refresh`].
    pub(crate) fn end_refresh(&self, peer: &str) {
        self.refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(peer);
    }

    /// The lock that admits one blocking lookup of `peer` at a time.
    pub(crate) fn gate(&self, peer: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(gates.entry(peer.to_owned()).or_default())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{Lookup, RecordCache};

    const SIGNED_UNTIL: u64 = 1_789_321_427;
    const READ_AT: u64 = 1_789_300_000;

    fn cache_with_record(now: Instant) -> (RecordCache, Arc<[u8]>) {
        let cache = RecordCache::default();
        let output: Arc<[u8]> = Arc::from(&b"record"[..]);
        cache.remember_at("pro", Arc::clone(&output), SIGNED_UNTIL, now, READ_AT);
        (cache, output)
    }

    #[test]
    fn a_record_is_fresh_then_stale_until_its_own_expiry() {
        let now = Instant::now();
        let (cache, output) = cache_with_record(now);
        assert_eq!(
            cache.lookup_at("pro", now, READ_AT),
            Lookup::Fresh(Arc::clone(&output))
        );
        let later = now + Duration::from_secs(301);
        assert_eq!(
            cache.lookup_at("pro", later, READ_AT + 301),
            Lookup::Stale(output),
            "a signed record past the fresh window was not kept for serving"
        );
    }

    // The record's own expiry wins over both windows: an expired record is
    // neither fresh nor stale, and it does not stay behind.
    #[test]
    fn an_expired_record_is_dropped_whatever_the_monotonic_clock_says() {
        let now = Instant::now();
        let (cache, _output) = cache_with_record(now);
        assert_eq!(cache.lookup_at("pro", now, SIGNED_UNTIL), Lookup::Missing);
        assert_eq!(cache.lookup_at("pro", now, READ_AT), Lookup::Missing);
    }

    #[test]
    fn a_record_that_expires_soon_is_fresh_only_until_then() {
        let now = Instant::now();
        let cache = RecordCache::default();
        cache.remember_at("pro", Arc::from(&b"r"[..]), READ_AT + 30, now, READ_AT);
        assert!(matches!(
            cache.lookup_at("pro", now + Duration::from_secs(31), READ_AT + 10),
            Lookup::Stale(_)
        ));
    }

    #[test]
    fn a_forgotten_record_is_missing() {
        let now = Instant::now();
        let (cache, _output) = cache_with_record(now);
        cache.forget("pro");
        assert_eq!(cache.lookup_at("pro", now, READ_AT), Lookup::Missing);
    }

    #[test]
    fn only_one_refresh_of_a_peer_runs_at_a_time() {
        let cache = RecordCache::default();
        assert!(cache.begin_refresh("pro"));
        assert!(!cache.begin_refresh("pro"), "a second refresh was admitted");
        assert!(cache.begin_refresh("solis"), "another peer was held back");
        cache.end_refresh("pro");
        assert!(
            cache.begin_refresh("pro"),
            "a finished refresh stayed claimed"
        );
    }

    #[test]
    fn one_peer_has_one_gate() {
        let cache = RecordCache::default();
        assert!(Arc::ptr_eq(&cache.gate("pro"), &cache.gate("pro")));
        assert!(!Arc::ptr_eq(&cache.gate("pro"), &cache.gate("solis")));
    }
}
