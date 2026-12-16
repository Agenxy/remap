// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::{
    AskFuture, PEER_CACHE_LIMIT, PeerResolveError, PeerResolver, RESOLVE_TIMEOUT, RecordSource,
    SupgangResolver,
};
use crate::peer_cache::{Lookup, Remembered};

const NODE: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const PAST_FRESH: Duration = Duration::from_secs(PEER_CACHE_LIMIT.as_secs() + 1);

fn record(expires_at: u64) -> Vec<u8> {
    let pin = "ab".repeat(32);
    format!(
        r#"{{"schema":"supgang.resolve/v5","status":"ok","node_id":"{NODE}","expires_at":{expires_at},"candidates":[{{"address":"127.0.0.1:4777","route_compatible":true,"preferred":true}}],"services":[{{"name":"dibs","port":4777,"key_pin":"{pin}"}}]}}"#
    )
    .into_bytes()
}

fn refusal() -> Vec<u8> {
    br#"{"schema":"supgang.resolve/v5","status":"error","error":"the peer was revoked"}"#.to_vec()
}

fn unknown_schema(expires_at: u64) -> Vec<u8> {
    String::from_utf8(record(expires_at))
        .unwrap_or_default()
        .replace("supgang.resolve/v5", "supgang.resolve/v4")
        .into_bytes()
}

/// Remembers a record for `peer`, read now and signed for `signed_for`.
fn remember(resolver: &SupgangResolver, peer: &str, signed_for: u64) {
    let inner = &resolver.inner;
    let (now, unix) = (inner.clock.now(), inner.clock.unix());
    let ticket = inner.records.ticket(now);
    let expires_at = unix + signed_for;
    let stored = inner.records.remember_at(
        peer,
        ticket,
        Arc::from(record(expires_at)),
        expires_at,
        now,
        unix,
    );
    assert_eq!(
        stored,
        Remembered::Applied,
        "the test's record was not remembered"
    );
}

/// A resolver with `source`, holding a stale record for `pro` that is
/// signed for another hour.
fn resolver_with_stale_record(source: Box<dyn RecordSource>) -> SupgangResolver {
    let resolver = SupgangResolver::from_source(PathBuf::from("/nonexistent/supgang"), source);
    remember(&resolver, "pro", 3_600);
    resolver.inner.clock.advance(PAST_FRESH);
    assert!(matches!(resolver.lookup("pro"), Lookup::Stale(_)));
    resolver
}

/// A Supgang that never answers, so a lookup runs out its
/// `RESOLVE_TIMEOUT` exactly as a stalled one does.
struct HangingSupgang;

impl RecordSource for HangingSupgang {
    fn ask<'a>(&'a self, _peer: &'a str) -> AskFuture<'a> {
        Box::pin(std::future::pending())
    }
}

type Answer = Result<Vec<u8>, PeerResolveError>;

/// A Supgang that gives a scripted answer per lookup, each after its own
/// delay, and counts them.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<(Duration, Answer)>>,
    asks: AtomicUsize,
}

impl Scripted {
    fn answering(answers: Vec<Answer>) -> Arc<Self> {
        Self::answering_after(
            answers
                .into_iter()
                .map(|answer| (Duration::ZERO, answer))
                .collect(),
        )
    }

    fn answering_after(answers: Vec<(Duration, Answer)>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into()),
            asks: AtomicUsize::new(0),
        })
    }

    fn asks(&self) -> usize {
        self.asks.load(Ordering::Relaxed)
    }
}

impl RecordSource for Arc<Scripted> {
    fn ask<'a>(&'a self, _peer: &'a str) -> AskFuture<'a> {
        self.asks.fetch_add(1, Ordering::Relaxed);
        let (delay, answer) = self
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or_else(|| {
                let nothing = PeerResolveError::Unavailable("nothing scripted".into());
                (Duration::ZERO, Err(nothing))
            });
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            answer
        })
    }
}

/// Lets a background refresh run to its end, timeouts included.
async fn let_refresh_finish() {
    tokio::time::sleep(RESOLVE_TIMEOUT + Duration::from_secs(1)).await;
}

// The outage this guards against: Supgang too slow to answer within
// RESOLVE_TIMEOUT under load, while a signed record for the peer is in
// hand. The request is answered from the record at once, and the refresh
// beside it, which times out, does not throw the record away.
#[tokio::test(start_paused = true)]
async fn a_hanging_supgang_neither_delays_a_signed_record_nor_drops_it() {
    let resolver = resolver_with_stale_record(Box::new(HangingSupgang));
    let started = Instant::now();
    let answer = resolver.resolve("pro", "dibs").await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the request waited"
    );
    assert!(answer.is_ok_and(|service| service.port == 4777));
    let_refresh_finish().await;
    assert!(
        matches!(resolver.lookup("pro"), Lookup::Stale(_)),
        "a refresh that timed out dropped a signed record"
    );
    let started = Instant::now();
    assert!(resolver.resolve_node("pro").await.is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the request waited"
    );
}

#[tokio::test(start_paused = true)]
async fn a_hanging_supgang_does_not_revive_an_expired_record() {
    let resolver = SupgangResolver::from_source(
        PathBuf::from("/nonexistent/supgang"),
        Box::new(HangingSupgang),
    );
    remember(&resolver, "solis", 1);
    resolver.inner.clock.advance(Duration::from_secs(2));
    let started = Instant::now();
    assert!(matches!(
        resolver.resolve_node("solis").await,
        Err(PeerResolveError::Unavailable(_))
    ));
    assert!(
        started.elapsed() >= RESOLVE_TIMEOUT,
        "an expired record was answered without asking Supgang"
    );
}

// Concurrent requests for a peer with no record wait on one lookup, and
// when it times out they all fail with it, rather than each waiting out
// another RESOLVE_TIMEOUT in turn.
#[tokio::test(start_paused = true)]
async fn concurrent_requests_for_an_unknown_peer_fail_together_when_supgang_hangs() {
    let resolver = Arc::new(SupgangResolver::from_source(
        PathBuf::from("/nonexistent/supgang"),
        Box::new(HangingSupgang),
    ));
    let started = Instant::now();
    let mut requests = tokio::task::JoinSet::new();
    for _request in 0..8 {
        let resolver = Arc::clone(&resolver);
        requests.spawn(async move { resolver.resolve_node("pro").await });
    }
    let mut failed = 0;
    while let Some(answer) = requests.join_next().await {
        assert!(matches!(answer, Ok(Err(PeerResolveError::Unavailable(_)))));
        failed += 1;
    }
    assert_eq!(failed, 8);
    assert!(
        started.elapsed() < RESOLVE_TIMEOUT + Duration::from_secs(1),
        "requests waited for Supgang one after another: {:?}",
        started.elapsed()
    );
    assert_eq!(
        resolver.inner.records.gate_count(),
        0,
        "a gate stayed behind"
    );
}

async fn refresh_answered(answer: Result<Vec<u8>, PeerResolveError>) -> Lookup {
    let source = Scripted::answering(vec![answer]);
    let resolver = resolver_with_stale_record(Box::new(Arc::clone(&source)));
    assert!(
        resolver.resolve("pro", "dibs").await.is_ok(),
        "a stale record was not served"
    );
    let_refresh_finish().await;
    assert_eq!(source.asks(), 1, "the stale record was not refreshed once");
    resolver.lookup("pro")
}

#[tokio::test(start_paused = true)]
async fn a_refresh_that_supgang_refuses_drops_the_record() {
    let unix = super::unix_now();
    assert_eq!(refresh_answered(Ok(refusal())).await, Lookup::Missing);
    assert_eq!(
        refresh_answered(Ok(record(unix.saturating_sub(1)))).await,
        Lookup::Missing,
        "an expired answer kept the record"
    );
    assert_eq!(
        refresh_answered(Ok(unknown_schema(unix + 3_600))).await,
        Lookup::Missing,
        "an answer in an unknown schema kept the record"
    );
    assert_eq!(
        refresh_answered(Ok(b"not json".to_vec())).await,
        Lookup::Missing,
        "a malformed answer kept the record"
    );
}

#[tokio::test(start_paused = true)]
async fn a_refresh_that_cannot_reach_supgang_keeps_the_record() {
    let kept = refresh_answered(Err(PeerResolveError::Unavailable("exit status 1".into()))).await;
    assert!(matches!(kept, Lookup::Stale(_)));
}

fn supgang_error(code: Option<&str>, message: &str) -> Vec<u8> {
    let code = code.map_or(String::new(), |code| format!(r#","code":"{code}""#));
    format!(r#"{{"schema":"supgang.error/v1","status":"error","error":"{message}"{code}}}"#)
        .into_bytes()
}

// Supgang reports its own trouble, busy, unresponsive or misconfigured, in
// the same error envelope as a refusal. That says nothing about the peer,
// so the signed record is kept; only an answer about the peer drops it.
#[tokio::test(start_paused = true)]
async fn a_busy_or_broken_local_supgang_keeps_the_record() {
    let local = [
        supgang_error(
            None,
            "the local Supgang service did not answer within 5 s; this computer may be heavily loaded",
        ),
        supgang_error(None, "local control socket operation failed"),
        supgang_error(
            None,
            "the local Supgang service has too many pending changes; retry shortly",
        ),
        supgang_error(None, "local control state directory failed validation"),
        supgang_error(Some("service_busy"), "anything"),
        supgang_error(Some("service_unresponsive"), "anything"),
        supgang_error(Some("service_unavailable"), "anything"),
        supgang_error(Some("local_state_invalid"), "anything"),
    ];
    for answer in local {
        let text = String::from_utf8_lossy(&answer).into_owned();
        assert!(
            matches!(refresh_answered(Ok(answer)).await, Lookup::Stale(_)),
            "a local fault dropped the record: {text}"
        );
    }
    let about_the_peer = [
        supgang_error(None, "no known peer significantly matches pro"),
        supgang_error(None, "local control socket operation failed was revoked"),
        supgang_error(
            Some("peer_revoked"),
            "the local Supgang service did not answer",
        ),
        supgang_error(Some("peer_unknown"), "anything"),
        supgang_error(
            Some("a_code_this_remap_does_not_know"),
            "the local Supgang service did not answer",
        ),
    ];
    for answer in about_the_peer {
        let text = String::from_utf8_lossy(&answer).into_owned();
        assert_eq!(
            refresh_answered(Ok(answer)).await,
            Lookup::Missing,
            "an answer about the peer kept the record: {text}"
        );
    }
}

// A service the record does not list is asked about again; a refusal then
// drops the record, exactly as a refresh's refusal does.
#[tokio::test(start_paused = true)]
async fn a_missing_service_asked_about_again_and_refused_drops_the_record() {
    let source = Scripted::answering(vec![Ok(refusal())]);
    let resolver = SupgangResolver::from_source(
        PathBuf::from("/nonexistent/supgang"),
        Box::new(Arc::clone(&source)),
    );
    remember(&resolver, "pro", 3_600);
    resolver.inner.clock.advance(Duration::from_secs(2));
    assert!(matches!(
        resolver.resolve("pro", "review").await,
        Err(PeerResolveError::Refused(_))
    ));
    assert_eq!(source.asks(), 1);
    assert_eq!(resolver.lookup("pro"), Lookup::Missing);
}

#[tokio::test(start_paused = true)]
async fn a_missing_service_in_a_record_read_just_now_is_not_asked_about_again() {
    let source = Scripted::answering(Vec::new());
    let resolver = SupgangResolver::from_source(
        PathBuf::from("/nonexistent/supgang"),
        Box::new(Arc::clone(&source)),
    );
    remember(&resolver, "pro", 3_600);
    assert_eq!(
        resolver.resolve("pro", "review").await,
        Err(PeerResolveError::NoService)
    );
    assert_eq!(source.asks(), 0, "Supgang was asked again at once");
}

#[tokio::test(start_paused = true)]
async fn a_fresh_record_answers_node_lookups_without_asking_supgang() {
    let source = Scripted::answering(Vec::new());
    let resolver = SupgangResolver::from_source(
        PathBuf::from("/nonexistent/supgang"),
        Box::new(Arc::clone(&source)),
    );
    remember(&resolver, "pro", 3_600);
    assert_eq!(resolver.resolve_node("pro").await, Ok([0x5a; 32]));
    assert_eq!(source.asks(), 0);
}

#[tokio::test]
async fn a_peer_with_no_record_waits_for_supgang_and_says_why_it_failed() {
    let resolver = SupgangResolver::at(PathBuf::from("/nonexistent/supgang"));
    assert!(matches!(
        resolver.resolve_node("pro").await,
        Err(PeerResolveError::Unavailable(_))
    ));
    assert_eq!(
        resolver.inner.records.gate_count(),
        0,
        "a gate stayed behind"
    );
    assert!(matches!(
        resolver.resolve_node("-pro").await,
        Err(PeerResolveError::Malformed(_))
    ));
}

/// Runs a slow lookup of `pro`, given the first scripted answer, and while
/// it waits a quick one, given the second. Returns the slow lookup's result.
async fn slow_lookup_overtaken_by(
    resolver: &Arc<SupgangResolver>,
) -> Result<Arc<[u8]>, PeerResolveError> {
    let slow = {
        let resolver = Arc::clone(resolver);
        tokio::spawn(async move { resolver.inner.fetch_or_forget("pro").await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _quick = resolver.inner.fetch_or_forget("pro").await;
    slow.await.unwrap_or_else(|_| {
        Err(PeerResolveError::Unavailable(
            "the slow lookup failed".into(),
        ))
    })
}

fn resolver_answering_after(answers: Vec<(Duration, Answer)>) -> Arc<SupgangResolver> {
    Arc::new(SupgangResolver::from_source(
        PathBuf::from("/nonexistent/supgang"),
        Box::new(Scripted::answering_after(answers)),
    ))
}

// A slow record overtaken by a refusal gives its caller that refusal, and
// says nothing about Supgang being unavailable: the next request asks.
#[tokio::test(start_paused = true)]
async fn a_record_overtaken_by_a_refusal_answers_with_the_refusal() {
    let expires_at = super::unix_now() + 3_600;
    let resolver = resolver_answering_after(vec![
        (Duration::from_secs(3), Ok(record(expires_at))),
        (Duration::ZERO, Ok(refusal())),
    ]);
    assert!(matches!(
        slow_lookup_overtaken_by(&resolver).await,
        Err(PeerResolveError::Refused(_))
    ));
    assert_eq!(
        resolver.lookup("pro"),
        Lookup::Missing,
        "a superseded answer opened the unavailable window"
    );
}

#[tokio::test(start_paused = true)]
async fn a_record_overtaken_by_a_record_answers_with_the_newer_one() {
    let unix = super::unix_now();
    let newer = record(unix + 7_200);
    let resolver = resolver_answering_after(vec![
        (Duration::from_secs(3), Ok(record(unix + 3_600))),
        (Duration::ZERO, Ok(newer.clone())),
    ]);
    let answer = slow_lookup_overtaken_by(&resolver).await;
    assert_eq!(answer.as_deref(), Ok(&newer[..]));
    assert!(matches!(resolver.lookup("pro"), Lookup::Fresh(output) if *output == newer[..]));
}

// An answer that comes back too long after its lookup started is not used,
// says so, and does not claim that Supgang is unavailable.
#[tokio::test(start_paused = true)]
async fn an_answer_too_late_to_order_says_so_and_does_not_block_retries() {
    let expires_at = super::unix_now() + 3_600;
    let resolver = resolver_answering_after(vec![(Duration::from_secs(1), Ok(record(expires_at)))]);
    let slow = {
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move { resolver.inner.fetch_or_forget("pro").await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    resolver.inner.clock.advance(Duration::from_secs(60));
    let answer = slow.await;
    assert!(
        matches!(&answer, Ok(Err(PeerResolveError::Unavailable(detail))) if detail.contains("too late")),
        "{answer:?}"
    );
    assert_eq!(resolver.lookup("pro"), Lookup::Missing);
}
