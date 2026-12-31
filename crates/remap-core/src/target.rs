// SPDX-License-Identifier: GPL-3.0-or-later
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

use crate::template::{self, TemplateNameError};
use crate::{
    MovedTarget, MovedTargetError, PeerMachine, PeerMachineError, RemapName, RemapNameError,
};

/// Supported upstream HTTP schemes.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum HttpScheme {
    /// Cleartext HTTP.
    Http,
    /// HTTP over TLS.
    Https,
}

impl Display for HttpScheme {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Http => "http",
            Self::Https => "https",
        })
    }
}

/// How Remap constructs the upstream HTTP `Host` value and TLS SNI.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum HostHeaderPolicy {
    /// Preserve the client-facing Remap name.
    PreserveClient,
    /// Replace it with the configured upstream host.
    UseUpstream,
}

impl HostHeaderPolicy {
    /// Returns the stable machine-readable value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreserveClient => "preserve-client",
            Self::UseUpstream => "use-upstream",
        }
    }
}

impl Display for HostHeaderPolicy {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A validated HTTP upstream host.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub enum UpstreamHost {
    /// A canonical hostname.
    Name(RemapName),
    /// An IPv4 or IPv6 address.
    Address(IpAddr),
}

impl Display for UpstreamHost {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => Display::fmt(name, formatter),
            Self::Address(IpAddr::V4(address)) => Display::fmt(address, formatter),
            Self::Address(IpAddr::V6(address)) => write!(formatter, "[{address}]"),
        }
    }
}

/// A validation failure for an HTTP upstream URL.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum HttpUpstreamError {
    /// The URL does not contain `scheme://authority`.
    InvalidUrl(String),
    /// Only HTTP and HTTPS are routed by the initial gateway.
    UnsupportedScheme(String),
    /// The authority has no host.
    MissingHost,
    /// User information is forbidden in persisted upstream URLs.
    CredentialsNotSupported,
    /// An upstream base URL cannot include a query.
    QueryNotSupported,
    /// An upstream base URL cannot include a fragment.
    FragmentNotSupported,
    /// Raw whitespace and control characters must be percent-encoded.
    InvalidCharacter,
    /// The port is missing, zero, non-numeric, or greater than 65535.
    InvalidPort(String),
    /// IPv6 literals must use URL brackets.
    UnbracketedIpv6,
    /// The hostname is invalid under Remap's canonical name policy.
    InvalidHost(RemapNameError),
}

impl Display for HttpUpstreamError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(value) => write!(formatter, "'{value}' is not an HTTP upstream URL"),
            Self::UnsupportedScheme(scheme) => write!(
                formatter,
                "the upstream scheme '{scheme}' is unsupported; use http or https"
            ),
            Self::MissingHost => formatter.write_str("an HTTP upstream URL must include a host"),
            Self::CredentialsNotSupported => {
                formatter.write_str("credentials are not accepted in an upstream URL")
            }
            Self::QueryNotSupported => {
                formatter.write_str("an upstream base URL cannot contain a query")
            }
            Self::FragmentNotSupported => {
                formatter.write_str("an upstream base URL cannot contain a fragment")
            }
            Self::InvalidCharacter => formatter.write_str(
                "an upstream URL cannot contain raw whitespace or control characters; percent-encode them",
            ),
            Self::InvalidPort(port) => write!(
                formatter,
                "the upstream port '{port}' must be an integer from 1 through 65535"
            ),
            Self::UnbracketedIpv6 => {
                formatter.write_str("an IPv6 URL host must be enclosed in brackets")
            }
            Self::InvalidHost(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for HttpUpstreamError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidHost(error) => Some(error),
            _ => None,
        }
    }
}

/// A canonical HTTP or HTTPS upstream base URL.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct HttpUpstream {
    scheme: HttpScheme,
    host: UpstreamHost,
    port: Option<NonZeroU16>,
    base_path: String,
    host_header_policy: HostHeaderPolicy,
}

impl HttpUpstream {
    /// Parses an upstream with the default use-upstream host policy.
    ///
    /// # Errors
    ///
    /// Returns a precise [`HttpUpstreamError`] when the URL uses an unsupported
    /// scheme, malformed authority, credentials, raw whitespace, control
    /// character, query, fragment, or bad port.
    pub fn parse(input: &str) -> Result<Self, HttpUpstreamError> {
        Self::parse_with_policy(input, HostHeaderPolicy::UseUpstream)
    }

    /// Parses an upstream with an explicit host policy.
    ///
    /// # Errors
    ///
    /// Returns a precise [`HttpUpstreamError`] when the URL uses an unsupported
    /// scheme, malformed authority, credentials, raw whitespace, control
    /// character, query, fragment, or bad port.
    pub fn parse_with_policy(
        input: &str,
        host_header_policy: HostHeaderPolicy,
    ) -> Result<Self, HttpUpstreamError> {
        if input
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(HttpUpstreamError::InvalidCharacter);
        }
        let (raw_scheme, remainder) = input
            .split_once("://")
            .ok_or_else(|| HttpUpstreamError::InvalidUrl(input.to_owned()))?;
        let scheme = match raw_scheme.to_ascii_lowercase().as_str() {
            "http" => HttpScheme::Http,
            "https" => HttpScheme::Https,
            _ => return Err(HttpUpstreamError::UnsupportedScheme(raw_scheme.to_owned())),
        };

        if remainder.contains('?') {
            return Err(HttpUpstreamError::QueryNotSupported);
        }
        if remainder.contains('#') {
            return Err(HttpUpstreamError::FragmentNotSupported);
        }

        let (authority, base_path) = remainder
            .find('/')
            .map_or((remainder, "/"), |index| remainder.split_at(index));
        if authority.is_empty() {
            return Err(HttpUpstreamError::MissingHost);
        }
        if authority.contains('@') {
            return Err(HttpUpstreamError::CredentialsNotSupported);
        }

        let (host, port) = Self::parse_authority(authority)?;
        Ok(Self {
            scheme,
            host,
            port,
            base_path: base_path.to_owned(),
            host_header_policy,
        })
    }

    /// Returns the upstream scheme.
    #[must_use]
    pub const fn scheme(&self) -> HttpScheme {
        self.scheme
    }

    /// Returns the upstream host.
    #[must_use]
    pub const fn host(&self) -> &UpstreamHost {
        &self.host
    }

    /// Returns an explicitly configured port.
    #[must_use]
    pub const fn port(&self) -> Option<NonZeroU16> {
        self.port
    }

    /// Returns the base path prepended by the future gateway.
    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Returns the explicit upstream host policy.
    #[must_use]
    pub const fn host_header_policy(&self) -> HostHeaderPolicy {
        self.host_header_policy
    }

    fn parse_authority(
        authority: &str,
    ) -> Result<(UpstreamHost, Option<NonZeroU16>), HttpUpstreamError> {
        if let Some(bracketed) = authority.strip_prefix('[') {
            let close_index = bracketed.find(']').ok_or(HttpUpstreamError::MissingHost)?;
            let (raw_address, trailing) = bracketed.split_at(close_index);
            let address = raw_address.parse::<Ipv6Addr>().map_err(|_| {
                HttpUpstreamError::InvalidHost(RemapNameError::AddressLiteral(
                    raw_address.to_owned(),
                ))
            })?;
            let trailing = trailing
                .strip_prefix(']')
                .ok_or(HttpUpstreamError::MissingHost)?;
            let port = if trailing.is_empty() {
                None
            } else {
                let raw_port = trailing
                    .strip_prefix(':')
                    .ok_or_else(|| HttpUpstreamError::InvalidUrl(authority.to_owned()))?;
                Some(Self::parse_port(raw_port)?)
            };
            return Ok((UpstreamHost::Address(IpAddr::V6(address)), port));
        }

        if authority.matches(':').count() > 1 {
            return Err(HttpUpstreamError::UnbracketedIpv6);
        }
        let (raw_host, port) = authority
            .rsplit_once(':')
            .map_or(Ok((authority, None)), |(host, raw_port)| {
                Self::parse_port(raw_port).map(|port| (host, Some(port)))
            })?;
        if raw_host.is_empty() {
            return Err(HttpUpstreamError::MissingHost);
        }

        let host = raw_host.parse::<IpAddr>().map_or_else(
            |_| {
                RemapName::parse(raw_host)
                    .map(UpstreamHost::Name)
                    .map_err(HttpUpstreamError::InvalidHost)
            },
            |address| Ok(UpstreamHost::Address(address)),
        )?;
        Ok((host, port))
    }

    fn parse_port(raw_port: &str) -> Result<NonZeroU16, HttpUpstreamError> {
        raw_port
            .parse::<NonZeroU16>()
            .map_err(|_| HttpUpstreamError::InvalidPort(raw_port.to_owned()))
    }
}

impl Display for HttpUpstream {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}://{}", self.scheme, self.host)?;
        if let Some(port) = self.port {
            write!(formatter, ":{port}")?;
        }
        formatter.write_str(&self.base_path)
    }
}

impl FromStr for HttpUpstream {
    type Err = HttpUpstreamError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

/// A validation failure for an inferred mapping destination.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum MappingTargetError {
    /// A moved destination or expiry is invalid.
    InvalidMoved(MovedTargetError),
    /// A DNS alias is not a valid Remap hostname.
    InvalidName(RemapNameError),
    /// An HTTP upstream is invalid.
    InvalidHttpUpstream(HttpUpstreamError),
    /// A `supgang://` target is invalid.
    InvalidPeerService(PeerServiceError),
    /// A `supgang://<selector>?<service>=<port>` target is invalid.
    InvalidPeerMachine(PeerMachineError),
}

impl Display for MappingTargetError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMoved(error) => Display::fmt(error, formatter),
            Self::InvalidName(error) => Display::fmt(error, formatter),
            Self::InvalidHttpUpstream(error) => Display::fmt(error, formatter),
            Self::InvalidPeerService(error) => Display::fmt(error, formatter),
            Self::InvalidPeerMachine(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for MappingTargetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidMoved(error) => Some(error),
            Self::InvalidName(error) => Some(error),
            Self::InvalidHttpUpstream(error) => Some(error),
            Self::InvalidPeerService(error) => Some(error),
            Self::InvalidPeerMachine(error) => Some(error),
        }
    }
}

/// A service on a Supgang peer, resolved at route time (ADR-0016).
///
/// `supgang://<peer>/<service>`: the peer as `supgang resolve` accepts it
/// and the service name as Supgang bounds it. Validated and stored as text;
/// the address, port, and key pin come from the peer's signed record when a
/// request is routed, never from this value.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct PeerService {
    peer: String,
    service: String,
    host_header_policy: HostHeaderPolicy,
    transport: PeerTransport,
}

/// What protects a peer service's bytes inside Supgang's tunnel (ADR-0026).
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum PeerTransport {
    /// `supgang://`: TLS to the key the peer advertises, verified end to end.
    PinnedTls,
    /// `supgang+http://`: plain HTTP carried only inside the authenticated
    /// tunnel, chosen explicitly by the owner and never inferred.
    PlaintextInTunnel,
}

impl PeerTransport {
    const fn scheme(self) -> &'static str {
        match self {
            Self::PinnedTls => "supgang://",
            Self::PlaintextInTunnel => "supgang+http://",
        }
    }
}

/// Maximum bytes in a peer selector, the bound Supgang's own names have.
pub const MAX_PEER_SELECTOR_BYTES: usize = 64;
/// Maximum bytes in a service name, the bound Supgang's advertisements have.
pub const MAX_SERVICE_NAME_BYTES: usize = 16;

impl PeerService {
    /// Parses `supgang://<peer>/<service>` or `supgang+http://<peer>/<service>`
    /// with an explicit host policy.
    ///
    /// # Errors
    ///
    /// Returns a precise [`PeerServiceError`] for a missing or malformed peer
    /// or service, or for anything past the service name.
    pub fn parse_with_policy(
        input: &str,
        host_header_policy: HostHeaderPolicy,
    ) -> Result<Self, PeerServiceError> {
        let (transport, remainder) = [PeerTransport::PinnedTls, PeerTransport::PlaintextInTunnel]
            .into_iter()
            .find_map(|transport| {
                input
                    .strip_prefix(transport.scheme())
                    .map(|remainder| (transport, remainder))
            })
            .ok_or_else(|| PeerServiceError::InvalidUrl(input.to_owned()))?;
        let (peer, service) = remainder
            .split_once('/')
            .ok_or(PeerServiceError::MissingService)?;
        if service.contains('/') || service.contains('?') || service.contains('#') {
            return Err(PeerServiceError::TrailingInput);
        }
        if template::placeholder(peer)?.is_none() && !peer_selector_valid(peer) {
            return Err(PeerServiceError::InvalidPeer(peer.to_owned()));
        }
        if template::placeholder(service)?.is_none() && !service_name_valid(service) {
            return Err(PeerServiceError::InvalidService(service.to_owned()));
        }
        template::arity([peer, service])?;
        Ok(Self {
            peer: peer.to_owned(),
            service: service.to_owned(),
            host_header_policy,
            transport,
        })
    }

    /// Returns the peer selector as the user wrote it.
    #[must_use]
    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Returns the advertised service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Returns how the upstream `Host` and SNI are formed.
    #[must_use]
    pub const fn host_header_policy(&self) -> HostHeaderPolicy {
        self.host_header_policy
    }

    /// Returns what protects the service's bytes inside the tunnel.
    #[must_use]
    pub const fn transport(&self) -> PeerTransport {
        self.transport
    }

    /// Returns how many name labels this target's placeholders read, or
    /// `None` when the peer and service are both literal (ADR-0032).
    #[must_use]
    pub fn template_arity(&self) -> Option<usize> {
        template::arity([&self.peer, &self.service]).ok().flatten()
    }

    /// Fills the placeholders from a name's labels, nearest the suffix first,
    /// and validates the result exactly as a literal target is validated.
    ///
    /// # Errors
    ///
    /// Returns [`TemplateNameError::LabelCount`] when the name supplies a
    /// different number of labels than the template reads, and
    /// [`TemplateNameError::Field`] when a label is not valid in its field.
    pub fn instantiate(&self, captures: &[&str]) -> Result<Self, TemplateNameError> {
        let Some(expected) = self.template_arity() else {
            return Ok(self.clone());
        };
        if captures.len() != expected {
            return Err(TemplateNameError::LabelCount {
                expected,
                found: captures.len(),
            });
        }
        let peer = template::fill(&self.peer, captures);
        let service = template::fill(&self.service, captures);
        if !peer_selector_valid(&peer) {
            return Err(TemplateNameError::Field(PeerServiceError::InvalidPeer(
                peer,
            )));
        }
        if !service_name_valid(&service) {
            return Err(TemplateNameError::Field(PeerServiceError::InvalidService(
                service,
            )));
        }
        Ok(Self {
            peer,
            service,
            host_header_policy: self.host_header_policy,
            transport: self.transport,
        })
    }
}

fn peer_selector_valid(peer: &str) -> bool {
    !peer.is_empty()
        && peer.len() <= MAX_PEER_SELECTOR_BYTES
        && !peer.starts_with('-')
        && !peer.contains(['{', '}'])
        && peer
            .chars()
            .all(|character| !character.is_control() && !character.is_whitespace())
}

pub(crate) fn service_name_valid(service: &str) -> bool {
    !service.is_empty()
        && service.len() <= MAX_SERVICE_NAME_BYTES
        && !service.starts_with('-')
        && service
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl Display for PeerService {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}{}/{}",
            self.transport.scheme(),
            self.peer,
            self.service
        )
    }
}

/// A validation failure for a `supgang://` target.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PeerServiceError {
    /// The input does not start with `supgang://`.
    InvalidUrl(String),
    /// No `/<service>` follows the peer.
    MissingService,
    /// The peer selector is empty, overlong, flag-shaped, or not printable.
    InvalidPeer(String),
    /// The service name is not one Supgang would advertise.
    InvalidService(String),
    /// Something follows the service name.
    TrailingInput,
    /// A field starts with `{` but is not `{1}` or `{2}`, or the
    /// placeholders skip a capture (ADR-0032).
    InvalidTemplate(String),
}

impl Display for PeerServiceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(value) => write!(
                formatter,
                "'{value}' is not a supgang:// or supgang+http:// target"
            ),
            Self::MissingService => formatter.write_str(
                "a supgang:// target names a peer and a service: supgang://<peer>/<service>",
            ),
            Self::InvalidPeer(peer) => write!(
                formatter,
                "'{peer}' is not a peer selector: a Supgang computer name, tag, fingerprint, or node id, \
                 up to {MAX_PEER_SELECTOR_BYTES} bytes, not starting with '-'"
            ),
            Self::InvalidService(service) => write!(
                formatter,
                "'{service}' is not a service name: 1 through {MAX_SERVICE_NAME_BYTES} lowercase ASCII \
                 letters, digits, or hyphens, not starting with a hyphen"
            ),
            Self::TrailingInput => {
                formatter.write_str("nothing may follow the service name in a supgang:// target")
            }
            Self::InvalidTemplate(value) => write!(
                formatter,
                "'{value}' is not a target template: a whole peer or service may be {{1}}, the label \
                 nearest the wildcard's suffix, or {{2}}, the next one, and {{2}} needs {{1}}"
            ),
        }
    }
}

impl Error for PeerServiceError {}

/// A direct DNS destination, DNS alias, routed HTTP service, or a service on
/// a Supgang peer.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub enum MappingTarget {
    /// A permanent redirect to another explicitly chosen Remap name.
    Moved(MovedTarget),
    /// Return an IPv4 or IPv6 DNS answer directly.
    DnsAddress(IpAddr),
    /// Resolve or return a DNS alias under the finalized DNS policy.
    DnsAlias(RemapName),
    /// Return loopback from DNS and route HTTP by Host or TLS SNI.
    Http(HttpUpstream),
    /// Return loopback from DNS and route to a Supgang peer's advertised
    /// service, resolved and key-pinned at route time (ADR-0016).
    Peer(PeerService),
    /// Return the mapping's reserved loopback address from DNS and carry
    /// each listed TCP port to the peer machine's exposed service through
    /// Supgang (ADR-0033).
    PeerMachine(PeerMachine),
}

/// The stable category of a mapping destination.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum MappingTargetKind {
    /// A permanent redirect to another explicitly chosen Remap name.
    Moved,
    /// A direct IPv4 or IPv6 DNS answer.
    DnsAddress,
    /// A DNS alias destination.
    DnsAlias,
    /// A locally routed HTTP or HTTPS service.
    Http,
    /// A service on a Supgang peer.
    Peer,
    /// A Supgang peer machine's exposed TCP services.
    PeerMachine,
}

impl MappingTargetKind {
    /// Returns the stable machine-readable value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Moved => "moved",
            Self::DnsAddress => "dns-address",
            Self::DnsAlias => "dns-alias",
            Self::Http => "http",
            Self::Peer => "peer",
            Self::PeerMachine => "peer-machine",
        }
    }
}

impl Display for MappingTargetKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl MappingTarget {
    /// Parses a destination and applies an explicit policy to HTTP upstreams.
    ///
    /// # Errors
    ///
    /// Returns a validation error when the input is neither an IP address, a
    /// valid alias hostname, nor a supported HTTP upstream.
    pub fn parse_with_http_policy(
        input: &str,
        host_header_policy: HostHeaderPolicy,
    ) -> Result<Self, MappingTargetError> {
        if input.starts_with("moved://") {
            return MovedTarget::parse(input)
                .map(Self::Moved)
                .map_err(MappingTargetError::InvalidMoved);
        }
        if let Some(remainder) = input.strip_prefix("supgang://")
            && !remainder.contains('/')
        {
            return PeerMachine::parse(input)
                .map(Self::PeerMachine)
                .map_err(MappingTargetError::InvalidPeerMachine);
        }
        if input.starts_with("supgang://") || input.starts_with("supgang+http://") {
            return PeerService::parse_with_policy(input, host_header_policy)
                .map(Self::Peer)
                .map_err(MappingTargetError::InvalidPeerService);
        }
        if input.contains("://") {
            return HttpUpstream::parse_with_policy(input, host_header_policy)
                .map(Self::Http)
                .map_err(MappingTargetError::InvalidHttpUpstream);
        }
        if let Ok(address) = input.parse::<IpAddr>() {
            return Ok(Self::DnsAddress(address));
        }
        RemapName::parse(input)
            .map(Self::DnsAlias)
            .map_err(MappingTargetError::InvalidName)
    }

    /// Returns how many name labels this target's placeholders read, or
    /// `None` for a literal target (ADR-0032).
    #[must_use]
    pub fn template_arity(&self) -> Option<usize> {
        match self {
            Self::Peer(service) => service.template_arity(),
            _ => None,
        }
    }

    /// Returns the stable destination category.
    #[must_use]
    pub const fn kind(&self) -> MappingTargetKind {
        match self {
            Self::Moved(_) => MappingTargetKind::Moved,
            Self::DnsAddress(_) => MappingTargetKind::DnsAddress,
            Self::DnsAlias(_) => MappingTargetKind::DnsAlias,
            Self::Http(_) => MappingTargetKind::Http,
            Self::Peer(_) => MappingTargetKind::Peer,
            Self::PeerMachine(_) => MappingTargetKind::PeerMachine,
        }
    }
}

impl Display for MappingTarget {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Moved(target) => Display::fmt(target, formatter),
            Self::DnsAddress(address) => Display::fmt(address, formatter),
            Self::DnsAlias(name) => Display::fmt(name, formatter),
            Self::Http(upstream) => Display::fmt(upstream, formatter),
            Self::Peer(service) => Display::fmt(service, formatter),
            Self::PeerMachine(machine) => Display::fmt(machine, formatter),
        }
    }
}

impl FromStr for MappingTarget {
    type Err = MappingTargetError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse_with_http_policy(input, HostHeaderPolicy::UseUpstream)
    }
}
