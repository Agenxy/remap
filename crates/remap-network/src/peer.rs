// SPDX-License-Identifier: GPL-3.0-or-later
//! Supgang peers as routed destinations (ADR-0016).
//!
//! A `supgang://<peer>/<service>` mapping is resolved when a request is
//! routed: Supgang says where the peer is now and which key its service
//! presents, this module remembers the answer for as long as it is signed
//! for (ADR-0042), and the gateway's TLS client for that key verifies the upstream
//! against it rather than the system roots. Remap never learns an address
//! at `set` time and never trusts one it did not get from a signed record.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::peer_cache::{Lookup, RecordCache};

/// The longest a resolved peer is remembered, however long its record lasts.
pub const PEER_CACHE_LIMIT: Duration = Duration::from_secs(300);
/// The longest one `supgang resolve` may take.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// The most output read back from Supgang.
const MAX_RESOLVE_OUTPUT: usize = 1 << 20;
/// The schema this resolver reads: the first that carries service rows.
const RESOLVE_SCHEMA: &str = "supgang.resolve/v5";

/// Where a peer's service is right now, from its signed record.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ResolvedPeerService {
    /// The peer's Supgang node identity, which its stream endpoint dials.
    pub node_id: [u8; 32],
    /// The address Supgang prefers from this machine.
    pub host: IpAddr,
    /// The port the service advertises.
    pub port: u16,
    /// SHA-256 of the service's TLS `SubjectPublicKeyInfo`.
    pub key_pin: [u8; 32],
    /// UNIX time after which the record is stale.
    pub expires_at: u64,
}

/// Why a peer could not be turned into a destination.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PeerResolveError {
    /// No `supgang` binary on this machine.
    NotInstalled,
    /// Supgang refused or could not answer, in its own words.
    Refused(String),
    /// Supgang answered with a schema this build does not read.
    Schema(String),
    /// The peer has no route-compatible address right now.
    NoAddress,
    /// The peer advertises no service by that name.
    NoService,
    /// The answer was not the shape a signed record has.
    Malformed(String),
    /// The peer's record has expired: nothing signed says where it is now.
    Expired,
    /// Supgang took too long or could not be run.
    Unavailable(String),
}

impl fmt::Display for PeerResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInstalled => formatter.write_str("Supgang is not installed on this machine"),
            Self::Refused(message) => write!(formatter, "Supgang refused: {message}"),
            Self::Schema(schema) => write!(
                formatter,
                "Supgang answered with schema {schema}; this Remap reads {RESOLVE_SCHEMA}"
            ),
            Self::NoAddress => formatter.write_str("the peer has no route-compatible address now"),
            Self::NoService => formatter.write_str("the peer does not advertise that service"),
            Self::Malformed(detail) => {
                write!(formatter, "Supgang's answer was not a record: {detail}")
            }
            Self::Expired => formatter.write_str("the peer's signed record has expired"),
            Self::Unavailable(detail) => {
                write!(formatter, "Supgang could not be asked: {detail}")
            }
        }
    }
}

impl std::error::Error for PeerResolveError {}

type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ResolvedPeerService, PeerResolveError>> + Send + 'a>>;

/// Answers where a peer's service is. The gateway holds one; tests hold a
/// stand-in.
pub trait PeerResolver: Send + Sync + fmt::Debug {
    /// Resolves one peer's advertised service.
    fn resolve<'a>(&'a self, peer: &'a str, service: &'a str) -> ResolveFuture<'a>;

    /// Resolves only the peer's node identity, for a service carried in
    /// plaintext inside the tunnel, which has no advertisement to read.
    fn resolve_node<'a>(&'a self, _peer: &'a str) -> NodeFuture<'a> {
        Box::pin(async { Err(PeerResolveError::Unavailable("no node resolution".into())) })
    }
}

type NodeFuture<'a> = Pin<Box<dyn Future<Output = Result<[u8; 32], PeerResolveError>> + Send + 'a>>;

/// The resolver that asks the `supgang` binary. It remembers each peer's
/// signed record and serves it past [`PEER_CACHE_LIMIT`], until the record's
/// own expiry, while one refresh runs beside the request (ADR-0042).
pub struct SupgangResolver {
    inner: Arc<Inner>,
}

struct Inner {
    command: PathBuf,
    source: Box<dyn RecordSource>,
    records: RecordCache,
}

type AskFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, PeerResolveError>> + Send + 'a>>;

/// Where signed records come from: the `supgang` binary, or a test's
/// stand-in. [`RESOLVE_TIMEOUT`] is applied around it, whichever it is.
trait RecordSource: Send + Sync {
    fn ask<'a>(&'a self, peer: &'a str) -> AskFuture<'a>;
}

/// Runs `supgang --json resolve <peer>`.
struct SupgangCommand(PathBuf);

impl RecordSource for SupgangCommand {
    fn ask<'a>(&'a self, peer: &'a str) -> AskFuture<'a> {
        Box::pin(ask(&self.0, peer))
    }
}

impl fmt::Debug for SupgangResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SupgangResolver")
            .field("command", &self.inner.command)
            .finish_non_exhaustive()
    }
}

impl SupgangResolver {
    /// Finds `supgang` on PATH or where the Agenxy installers put it, which
    /// a daemon's PATH does not list. `None` when it is nowhere.
    #[must_use]
    pub fn discover() -> Option<Self> {
        let mut candidates: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            candidates.push(home.join(".local").join("bin"));
            candidates.push(home.join(".cargo").join("bin"));
        }
        candidates.push(PathBuf::from("/usr/local/bin"));
        candidates.push(PathBuf::from("/opt/homebrew/bin"));
        candidates
            .into_iter()
            .map(|directory| directory.join("supgang"))
            .find(|path| path.is_file())
            .map(Self::at)
    }

    /// A resolver for an explicit binary.
    #[must_use]
    pub fn at(command: PathBuf) -> Self {
        Self {
            inner: Arc::new(Inner {
                source: Box::new(SupgangCommand(command.clone())),
                command,
                records: RecordCache::default(),
            }),
        }
    }

    /// The peer's current signed record. A fresh one is served as is; a
    /// stale one is served while it is refreshed in the background; only a
    /// peer with nothing usable waits, one lookup at a time.
    async fn record(&self, peer: &str) -> Result<Arc<[u8]>, PeerResolveError> {
        refuse_flag_shaped(peer)?;
        match self.lookup(peer) {
            Lookup::Fresh(output) => return Ok(output),
            Lookup::Stale(output) => {
                self.refresh_beside(peer);
                return Ok(output);
            }
            Lookup::Missing => {}
        }
        let gate = self.inner.records.gate(peer);
        let _admitted = gate.lock().await;
        match self.lookup(peer) {
            Lookup::Fresh(output) | Lookup::Stale(output) => Ok(output),
            Lookup::Missing => self.inner.fetch(peer).await,
        }
    }

    fn lookup(&self, peer: &str) -> Lookup {
        self.inner
            .records
            .lookup_at(peer, Instant::now(), unix_now())
    }

    /// Starts the one refresh of `peer`, outside any request. Supgang being
    /// slow or absent keeps the signed record; Supgang contradicting it, by
    /// refusing the peer or answering with something that is not a current
    /// record, drops it.
    fn refresh_beside(&self, peer: &str) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.inner.records.begin_refresh(peer) {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let peer = peer.to_owned();
        runtime.spawn(async move {
            if let Err(error) = inner.fetch(&peer).await
                && !matches!(error, PeerResolveError::Unavailable(_))
            {
                inner.records.forget(&peer);
            }
            inner.records.end_refresh(&peer);
        });
    }
}

impl Inner {
    /// Asks Supgang and remembers the answer when it is a current record.
    async fn fetch(&self, peer: &str) -> Result<Arc<[u8]>, PeerResolveError> {
        let output = tokio::time::timeout(RESOLVE_TIMEOUT, self.source.ask(peer))
            .await
            .map_err(|_elapsed| PeerResolveError::Unavailable("timed out".into()))??;
        let unix = unix_now();
        let (_envelope, _node, expires_at) = current_record(&output, unix)?;
        let output: Arc<[u8]> = Arc::from(output);
        self.records
            .remember_at(peer, Arc::clone(&output), expires_at, Instant::now(), unix);
        Ok(output)
    }
}

// The peer is the one caller-supplied word on Supgang's argv; the target
// parser refused a flag-shaped one, and it is refused again here.
fn refuse_flag_shaped(peer: &str) -> Result<(), PeerResolveError> {
    if peer.is_empty() || peer.starts_with('-') {
        return Err(PeerResolveError::Malformed(
            "a peer selector cannot start with '-'".into(),
        ));
    }
    Ok(())
}

async fn ask(command: &Path, peer: &str) -> Result<Vec<u8>, PeerResolveError> {
    refuse_flag_shaped(peer)?;
    let mut child = Command::new(command)
        .args(["--json", "resolve", peer])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| PeerResolveError::Unavailable(error.kind().to_string()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| PeerResolveError::Unavailable("no output pipe".into()))?;
    let read = async {
        let mut output = Vec::new();
        let mut limited = (&mut stdout).take(MAX_RESOLVE_OUTPUT as u64 + 1);
        limited
            .read_to_end(&mut output)
            .await
            .map_err(|error| PeerResolveError::Unavailable(error.kind().to_string()))?;
        let status = child
            .wait()
            .await
            .map_err(|error| PeerResolveError::Unavailable(error.kind().to_string()))?;
        Ok::<_, PeerResolveError>((output, status))
    };
    // Bounded by the caller's RESOLVE_TIMEOUT; dropping this future kills
    // the child.
    let (output, status) = read.await?;
    if output.len() > MAX_RESOLVE_OUTPUT {
        return Err(PeerResolveError::Malformed(
            "the answer was too large".into(),
        ));
    }
    if !status.success() && !looks_like_envelope(&output) {
        return Err(PeerResolveError::Unavailable(format!(
            "exit status {status}"
        )));
    }
    Ok(output)
}

fn looks_like_envelope(output: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(output)
        .is_ok_and(|value| value.get("schema").is_some())
}

impl PeerResolver for SupgangResolver {
    fn resolve<'a>(&'a self, peer: &'a str, service: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            let output = self.record(peer).await?;
            match parse_resolution(&output, service, unix_now()) {
                // A service the remembered record does not list may have
                // been advertised since: ask once more before saying so.
                Err(PeerResolveError::NoService) => {
                    let output = self.inner.fetch(peer).await?;
                    parse_resolution(&output, service, unix_now())
                }
                answer => answer,
            }
        })
    }

    fn resolve_node<'a>(&'a self, peer: &'a str) -> NodeFuture<'a> {
        Box::pin(async move {
            let output = self.record(peer).await?;
            parse_node(&output, unix_now())
        })
    }
}

#[derive(Deserialize)]
struct ResolveEnvelope {
    schema: String,
    status: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    node_id: String,
    expires_at: Option<u64>,
    #[serde(default)]
    candidates: Vec<Candidate>,
    #[serde(default)]
    services: Vec<ServiceRow>,
}

#[derive(Deserialize)]
struct Candidate {
    address: String,
    #[serde(default)]
    route_compatible: bool,
    #[serde(default)]
    preferred: bool,
}

#[derive(Deserialize)]
struct ServiceRow {
    name: String,
    port: u16,
    key_pin: String,
}

/// Reads one `supgang resolve` answer into the destination for `service`,
/// as of `now` (UNIX seconds): a record that has expired names nothing, and
/// one without an expiry is not a record.
///
/// # Errors
///
/// Returns why the answer names no destination: a refusal, an unknown
/// schema, an expired or unbounded record, no route-compatible address, no
/// such service, or a malformed pin.
pub fn parse_resolution(
    output: &[u8],
    service: &str,
    now: u64,
) -> Result<ResolvedPeerService, PeerResolveError> {
    let (envelope, node_id, expires_at) = current_record(output, now)?;
    let host = envelope
        .candidates
        .iter()
        .filter(|candidate| candidate.route_compatible)
        .max_by_key(|candidate| candidate.preferred)
        .and_then(|candidate| host_of(&candidate.address))
        .ok_or(PeerResolveError::NoAddress)?;
    let row = envelope
        .services
        .iter()
        .find(|row| row.name == service)
        .ok_or(PeerResolveError::NoService)?;
    if row.port == 0 {
        return Err(PeerResolveError::Malformed("service port zero".into()));
    }
    let key_pin = decode_pin(&row.key_pin)
        .ok_or_else(|| PeerResolveError::Malformed("the key pin is not 64 hex digits".into()))?;
    Ok(ResolvedPeerService {
        node_id,
        host,
        port: row.port,
        key_pin,
        expires_at,
    })
}

/// Reads only the node identity from one `supgang resolve` answer, for a
/// plaintext-in-tunnel service. The record must still be current: an expired
/// one names no node.
///
/// # Errors
///
/// Returns why the answer names no current node.
pub fn parse_node(output: &[u8], now: u64) -> Result<[u8; 32], PeerResolveError> {
    current_record(output, now).map(|(_envelope, node_id, _expires_at)| node_id)
}

/// A current, well-formed record, its node identity, and its expiry.
fn current_record(
    output: &[u8],
    now: u64,
) -> Result<(ResolveEnvelope, [u8; 32], u64), PeerResolveError> {
    let envelope: ResolveEnvelope = serde_json::from_slice(output)
        .map_err(|error| PeerResolveError::Malformed(error.to_string()))?;
    if envelope.status == "error" {
        return Err(PeerResolveError::Refused(envelope.error));
    }
    if envelope.schema != RESOLVE_SCHEMA {
        return Err(PeerResolveError::Schema(envelope.schema));
    }
    if envelope.status != "ok" {
        return Err(PeerResolveError::Malformed(format!(
            "status {}",
            envelope.status
        )));
    }
    let expires_at = envelope
        .expires_at
        .ok_or_else(|| PeerResolveError::Malformed("no expiry on the record".into()))?;
    if expires_at <= now {
        return Err(PeerResolveError::Expired);
    }
    let node_id = decode_pin(&envelope.node_id)
        .ok_or_else(|| PeerResolveError::Malformed("the node id is not 64 hex digits".into()))?;
    Ok((envelope, node_id, expires_at))
}

/// The host of a Supgang candidate `host:port`; the port is Supgang's own.
fn host_of(address: &str) -> Option<IpAddr> {
    let host = address
        .rsplit_once(':')
        .map_or(address, |(host, _port)| host)
        .trim_start_matches('[')
        .trim_end_matches(']');
    host.parse().ok()
}

fn decode_pin(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut pin = [0_u8; 32];
    for (index, byte) in pin.iter_mut().enumerate() {
        let pair = text.get(index * 2..index * 2 + 2)?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(pin)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Verifies an upstream against exactly one advertised key.
///
/// One verifier, and one TLS client, per key (ADR-0016): every connection
/// the client holds, pooled or new, was verified against this key, so a
/// pin can never be reused for another peer, and a peer whose key changes
/// gets a fresh client. The certificate at the top of the presented chain
/// must carry the key, and the leaf must be issued under it for this host:
/// a chain with the peer's public CA appended to a stranger's leaf matches
/// the key and is still refused. No system root is consulted.
#[derive(Debug)]
pub struct PinnedVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedVerifier {
    /// A verifier for one advertised key.
    #[must_use]
    pub const fn for_pin(pin: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
        Self { pin, provider }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let top = intermediates.last().unwrap_or(end_entity);
        let spki = subject_public_key_info(top.as_ref()).ok_or_else(|| {
            rustls::Error::General("the upstream certificate is not X.509".into())
        })?;
        let digest: [u8; 32] = Sha256::digest(spki).into();
        if digest != self.pin {
            return Err(rustls::Error::General(
                "the upstream presents a key its peer did not advertise".into(),
            ));
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(top.clone().into_owned())
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&self.provider),
        )
        .build()
        .map_err(|error| rustls::Error::General(error.to_string()))?;
        let chain: Vec<CertificateDer<'_>> = intermediates
            .iter()
            .take(intermediates.len().saturating_sub(1))
            .cloned()
            .collect();
        verifier.verify_server_cert(end_entity, &chain, server_name, &[], now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The DER bytes of a certificate's `SubjectPublicKeyInfo`, the value whose
/// SHA-256 is the pin (RFC 7469). A bounded walk of the outer structure:
/// `Certificate { TBSCertificate { [0] version?, serial, signature, issuer,
/// validity, subject, subjectPublicKeyInfo, ... } ... }`.
#[must_use]
pub fn subject_public_key_info(certificate: &[u8]) -> Option<&[u8]> {
    let (certificate_contents, _signature) = der_element(certificate, 0x30)?;
    let (tbs, _) = der_element(certificate_contents, 0x30)?;
    let mut rest = tbs;
    if rest.first() == Some(&0xA0) {
        rest = der_skip(rest)?;
    }
    for _field in 0..5 {
        rest = der_skip(rest)?;
    }
    let (_contents, after) = der_span(rest)?;
    Some(&rest[..rest.len() - after.len()])
}

/// Splits one DER element of the expected tag into (contents, following).
fn der_element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if *input.first()? != tag {
        return None;
    }
    der_span(input)
}

/// Skips one DER element of any tag.
fn der_skip(input: &[u8]) -> Option<&[u8]> {
    let (_contents, rest) = der_span(input)?;
    Some(rest)
}

/// Splits one DER element of any tag into (contents, following).
fn der_span(input: &[u8]) -> Option<(&[u8], &[u8])> {
    input.first()?;
    let (length, header) = der_length(&input[1..])?;
    let start = 1 + header;
    let end = start.checked_add(length)?;
    Some((input.get(start..end)?, &input[end..]))
}

/// Reads a DER length, returning (length, bytes the length occupied).
fn der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 0x80 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 {
        return None;
    }
    let mut length = 0_usize;
    for byte in input.get(1..=count)? {
        length = length.checked_shl(8)?.checked_add(usize::from(*byte))?;
    }
    Some((length, 1 + count))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{
        AskFuture, PeerResolveError, PeerResolver, RecordSource, SupgangResolver, unix_now,
    };

    const NODE: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

    fn record(expires_at: u64) -> Arc<[u8]> {
        let pin = "ab".repeat(32);
        Arc::from(
            format!(
                r#"{{"schema":"supgang.resolve/v5","status":"ok","node_id":"{NODE}","expires_at":{expires_at},"candidates":[{{"address":"127.0.0.1:4777","route_compatible":true,"preferred":true}}],"services":[{{"name":"dibs","port":4777,"key_pin":"{pin}"}}]}}"#
            )
            .into_bytes(),
        )
    }

    /// A resolver whose Supgang cannot be run, holding a record for `pro`
    /// that was read `age` ago and is signed for another hour.
    fn resolver_with_record_read(age: Duration) -> Option<SupgangResolver> {
        let resolver = SupgangResolver::at(PathBuf::from("/nonexistent/supgang"));
        let unix = unix_now();
        let read_at = Instant::now().checked_sub(age)?;
        resolver.inner.records.remember_at(
            "pro",
            record(unix + 3_600),
            unix + 3_600,
            read_at,
            unix,
        );
        Some(resolver)
    }

    // The outage this guards against: Supgang too slow to answer within
    // RESOLVE_TIMEOUT under load, while a signed record for the peer is in
    // hand. The request is answered from the record at once, and the failed
    // refresh beside it does not throw the record away.
    #[tokio::test]
    async fn a_stale_signed_record_is_served_while_supgang_cannot_answer() {
        let Some(resolver) = resolver_with_record_read(Duration::from_secs(301)) else {
            return;
        };
        let started = Instant::now();
        let answer = resolver.resolve("pro", "dibs").await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the request waited"
        );
        assert!(answer.is_ok_and(|service| service.port == 4777));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            resolver.resolve_node("pro").await.is_ok(),
            "a refresh that could not reach Supgang dropped a signed record"
        );
    }

    /// A Supgang that never answers, so a lookup runs out its
    /// `RESOLVE_TIMEOUT` exactly as a stalled one does.
    struct HangingSupgang;

    impl RecordSource for HangingSupgang {
        fn ask<'a>(&'a self, _peer: &'a str) -> AskFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn a_hanging_supgang_neither_delays_a_signed_record_nor_revives_an_expired_one() {
        let mut resolver = SupgangResolver::at(PathBuf::from("/nonexistent/supgang"));
        let Some(inner) = Arc::get_mut(&mut resolver.inner) else {
            return;
        };
        inner.source = Box::new(HangingSupgang);
        let unix = unix_now();
        let Some(read_at) = Instant::now().checked_sub(Duration::from_secs(301)) else {
            return;
        };
        resolver.inner.records.remember_at(
            "pro",
            record(unix + 3_600),
            unix + 3_600,
            read_at,
            unix,
        );
        resolver
            .inner
            .records
            .remember_at("solis", record(unix + 1), unix + 1, read_at, unix);
        let started = Instant::now();
        assert!(resolver.resolve("pro", "dibs").await.is_ok());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the request waited"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        let started = Instant::now();
        assert!(matches!(
            resolver.resolve_node("solis").await,
            Err(PeerResolveError::Unavailable(_))
        ));
        assert!(
            started.elapsed() >= super::RESOLVE_TIMEOUT,
            "an expired record was answered without asking Supgang"
        );
    }

    #[tokio::test]
    async fn a_fresh_record_answers_node_lookups_without_asking_supgang() {
        let Some(resolver) = resolver_with_record_read(Duration::ZERO) else {
            return;
        };
        let node = resolver.resolve_node("pro").await;
        assert_eq!(node, Ok([0x5a; 32]));
    }

    #[tokio::test]
    async fn a_peer_with_no_record_waits_for_supgang_and_says_why_it_failed() {
        let resolver = SupgangResolver::at(PathBuf::from("/nonexistent/supgang"));
        assert!(matches!(
            resolver.resolve_node("pro").await,
            Err(PeerResolveError::Unavailable(_))
        ));
        assert!(matches!(
            resolver.resolve_node("-pro").await,
            Err(PeerResolveError::Malformed(_))
        ));
    }
}
