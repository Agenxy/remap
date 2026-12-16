// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Lookup, Newer, RecordCache, Remembered, Ticket, UNAVAILABLE_FOR};
use crate::peer::PeerResolveError;

const SIGNED_UNTIL: u64 = 1_789_321_427;
const READ_AT: u64 = 1_789_300_000;

fn revoked() -> PeerResolveError {
    PeerResolveError::Refused("the peer was revoked".into())
}

fn remember(cache: &RecordCache, ticket: Ticket, output: &[u8], now: Instant) -> Remembered {
    cache.remember_at("pro", ticket, Arc::from(output), SIGNED_UNTIL, now, READ_AT)
}

fn cache_with_record(now: Instant) -> (RecordCache, Arc<[u8]>) {
    let cache = RecordCache::default();
    let output: Arc<[u8]> = Arc::from(&b"record"[..]);
    let ticket = cache.ticket(now);
    assert_eq!(remember(&cache, ticket, &output, now), Remembered::Applied);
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
    let ticket = cache.ticket(now);
    let remembered = cache.remember_at(
        "pro",
        ticket,
        Arc::from(&b"r"[..]),
        READ_AT + 30,
        now,
        READ_AT,
    );
    assert_eq!(remembered, Remembered::Applied);
    assert!(matches!(
        cache.lookup_at("pro", now + Duration::from_secs(31), READ_AT + 10),
        Lookup::Stale(_)
    ));
}

#[test]
fn a_forgotten_record_is_missing() {
    let now = Instant::now();
    let (cache, _output) = cache_with_record(now);
    cache.forget("pro", cache.ticket(now), revoked(), now);
    assert_eq!(cache.lookup_at("pro", now, READ_AT), Lookup::Missing);
}

// Lookup A starts, then lookup B. B hears the peer refused and drops the
// record; A, slow, then comes back with the old record. A started first,
// so its answer is older than B's: it must not bring the peer back, and
// A's caller is given the refusal that applied.
#[test]
fn an_older_record_does_not_override_a_newer_refusal() {
    let now = Instant::now();
    let (cache, _output) = cache_with_record(now);
    let older = cache.ticket(now);
    let newer = cache.ticket(now);
    cache.forget("pro", newer, revoked(), now);
    let late = now + Duration::from_secs(4);
    assert_eq!(
        remember(&cache, older, b"old", late),
        Remembered::Superseded(Newer::Refused(revoked())),
        "an older lookup's record was applied over a newer refusal"
    );
    assert_eq!(cache.lookup_at("pro", late, READ_AT), Lookup::Missing);
}

#[test]
fn an_older_record_gives_way_to_a_newer_record() {
    let now = Instant::now();
    let cache = RecordCache::default();
    let older = cache.ticket(now);
    let newer = cache.ticket(now);
    assert_eq!(remember(&cache, newer, b"new", now), Remembered::Applied);
    assert_eq!(
        remember(&cache, older, b"old", now),
        Remembered::Superseded(Newer::Record(Arc::from(&b"new"[..])))
    );
    assert_eq!(
        cache.lookup_at("pro", now, READ_AT),
        Lookup::Fresh(Arc::from(&b"new"[..]))
    );
}

// Lookup A starts, then lookup B. B comes back with a record; A, which
// overlapped it, comes back later with a refusal. The refusal wins: asking
// Supgang again is better than serving a peer it has just refused. A
// record from a lookup that started before B still cannot return.
#[test]
fn a_refusal_wins_over_a_record_from_an_overlapping_lookup() {
    let now = Instant::now();
    let cache = RecordCache::default();
    let older = cache.ticket(now);
    let newer = cache.ticket(now);
    let oldest_record = cache.ticket(now);
    assert_eq!(remember(&cache, newer, b"new", now), Remembered::Applied);
    cache.forget("pro", older, revoked(), now);
    assert_eq!(
        cache.lookup_at("pro", now, READ_AT),
        Lookup::Missing,
        "a record outlived a refusal that arrived after it"
    );
    assert!(matches!(
        remember(&cache, older, b"old", now),
        Remembered::Superseded(Newer::Refused(_))
    ));
    let next = cache.ticket(now);
    assert_eq!(remember(&cache, next, b"next", now), Remembered::Applied);
    assert!(
        matches!(
            remember(&cache, oldest_record, b"x", now),
            Remembered::Superseded(_)
        ),
        "a record from before the newest one was applied"
    );
}

#[test]
fn an_answer_too_old_to_order_is_dropped_as_too_late() {
    let now = Instant::now();
    let cache = RecordCache::default();
    let ticket = cache.ticket(now);
    let much_later = now + Duration::from_secs(60);
    assert_eq!(
        remember(&cache, ticket, b"r", much_later),
        Remembered::TooOld
    );
    assert_eq!(cache.lookup_at("pro", much_later, READ_AT), Lookup::Missing);
}

#[test]
fn an_unavailable_peer_answers_so_for_a_moment_without_shadowing_a_record() {
    let now = Instant::now();
    let cache = RecordCache::default();
    cache.mark_unavailable("solis", cache.ticket(now), "timed out", now);
    assert_eq!(
        cache.lookup_at("solis", now, READ_AT),
        Lookup::Unavailable(Arc::from("timed out"))
    );
    assert_eq!(
        cache.lookup_at("solis", now + UNAVAILABLE_FOR, READ_AT),
        Lookup::Missing,
        "an unavailability outlived its window"
    );

    let (cache, output) = cache_with_record(now);
    cache.mark_unavailable("pro", cache.ticket(now), "timed out", now);
    assert_eq!(cache.lookup_at("pro", now, READ_AT), Lookup::Fresh(output));
}

// A lookup that timed out after a later one heard a refusal says nothing
// newer than that refusal, and does not turn it into "unavailable".
#[test]
fn an_older_unavailability_does_not_replace_a_newer_refusal() {
    let now = Instant::now();
    let cache = RecordCache::default();
    let older = cache.ticket(now);
    let newer = cache.ticket(now);
    cache.forget("pro", newer, revoked(), now);
    cache.mark_unavailable("pro", older, "timed out", now);
    assert_eq!(cache.lookup_at("pro", now, READ_AT), Lookup::Missing);
}

#[test]
fn spent_bookkeeping_is_pruned() {
    let now = Instant::now();
    let cache = RecordCache::default();
    cache.forget("pro", cache.ticket(now), revoked(), now);
    cache.mark_unavailable("solis", cache.ticket(now), "timed out", now);
    let later = now + Duration::from_secs(60);
    cache.mark_unavailable("other", cache.ticket(later), "timed out", later);
    let slots = cache
        .slots
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(slots.keys().collect::<Vec<_>>(), vec!["other"]);
}

#[test]
fn only_one_refresh_of_a_peer_runs_at_a_time() {
    let cache = Arc::new(RecordCache::default());
    let claim = cache.claim_refresh("pro");
    assert!(claim.is_some());
    assert!(
        cache.claim_refresh("pro").is_none(),
        "a second refresh was admitted"
    );
    assert!(
        cache.claim_refresh("solis").is_some(),
        "another peer was held back"
    );
    drop(claim);
    assert!(
        cache.claim_refresh("pro").is_some(),
        "a finished refresh stayed claimed"
    );
}

#[tokio::test]
async fn a_refresh_whose_task_panics_releases_its_claim() {
    let cache = Arc::new(RecordCache::default());
    let claim = cache.claim_refresh("pro");
    let task = tokio::spawn(async move {
        let _claim = claim;
        std::panic::resume_unwind(Box::new("the refresh failed"));
    });
    assert!(task.await.is_err_and(|error| error.is_panic()));
    assert!(
        cache.claim_refresh("pro").is_some(),
        "a panicked refresh stayed claimed"
    );
}

#[tokio::test]
async fn one_peer_is_admitted_at_a_time_and_its_gate_goes_with_the_last_holder() {
    let cache = Arc::new(RecordCache::default());
    let admitted = cache.admit("pro").await;
    let other = cache.admit("solis").await;
    assert_eq!(cache.gate_count(), 2);
    let waiting = tokio::time::timeout(Duration::from_millis(50), cache.admit("pro")).await;
    assert!(waiting.is_err(), "a second lookup of one peer was admitted");
    drop(other);
    drop(admitted);
    assert_eq!(cache.gate_count(), 0, "a released gate stayed behind");
}
