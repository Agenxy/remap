// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// One enabled network service with a DNS protocol, as SystemConfiguration
/// reports it at one moment.
struct ObservedNetworkService: Equatable, Sendable {
    let serviceID: String
    /// Persisted DNS protocol configuration, property-list encoded; nil when absent.
    let configuration: Data?
    /// Whether the persisted DNS protocol is enabled.
    let enabled: Bool
    /// Effective DNS server addresses; nil when the service has no effective
    /// DNS entry because its interface is down, asleep, or not yet configured.
    let effectiveServers: [String]?
    /// Usable IPv4 resolvers from the service's DHCP option 6, in lease order.
    let dhcpServers: [String]
    let networkSignature: Data?
}

/// A consistent reading of the services and the global resolver.
struct NetworkSnapshot: Equatable, Sendable {
    let services: [ObservedNetworkService]
    let globalServers: [String]
    /// The service macOS ranks primary, which may be one a VPN publishes
    /// only in the dynamic store and so is absent from `services`.
    let primaryServiceID: String?

    init(services: [ObservedNetworkService], globalServers: [String], primaryServiceID: String? = nil) {
        self.services = services
        self.globalServers = globalServers
        self.primaryServiceID = primaryServiceID
    }

    func service(_ serviceID: String) -> ObservedNetworkService? {
        services.first { $0.serviceID == serviceID }
    }
}

/// One compare-and-set change to a service's persisted DNS protocol.
struct ServiceConfigurationChange: Equatable, Sendable {
    let serviceID: String
    let expectedConfiguration: Data?
    let expectedEnabled: Bool
    let configuration: Data?
    let enabled: Bool
}

/// The SystemConfiguration effects resolver handoff and restoration need.
/// The product adapter is `SystemNetworkConfiguration`; tests use a model.
protocol NativeNetworkConfiguring: Sendable {
    func snapshot() throws -> NetworkSnapshot
    /// Applies every change in one authorized preferences session, refusing
    /// all of them with `configurationConflict` when any service no longer
    /// holds its expected configuration, then commits and applies.
    func commit(_ changes: [ServiceConfigurationChange]) throws
    /// Proves the activation's owner is the console user and the loopback
    /// listener answers before any service is pointed at it.
    func preflightLoopback(ownerUID: UInt32) throws
}

/// The durable activation record, as handoff and restoration use it.
protocol ActivationRecordStoring: Sendable {
    func read() throws -> ActivationRecord
    func replace(_ record: ActivationRecord) throws
    func remove() throws
}

extension ActivationStore: ActivationRecordStoring {}

/// Whether the persisted DNS protocol matches an encoded configuration,
/// ignoring dictionary order, and is enabled as expected. A configuration
/// that names nothing matches an absent one.
func persistedMatches(
    _ service: ObservedNetworkService,
    configuration: Data?,
    enabled: Bool
) throws -> Bool {
    guard service.enabled == enabled else { return false }
    switch (service.configuration, configuration) {
    case (nil, nil):
        return true
    case let (current?, expected?):
        return try PropertyLists.equal(PropertyLists.decode(current), encoded: expected)
    case let (current?, nil):
        return try namesNothing(current)
    case let (nil, expected?):
        return try namesNothing(expected)
    }
}

/// Whether an encoded DNS configuration says nothing: every value is an
/// empty list, dictionary, or string. macOS resolves through the network's
/// own servers for it exactly as for an absent configuration, and a macOS
/// upgrade migrates an absent one to an empty `ServerAddresses` list
/// (ADR-0044). A server, a search domain, or any other value is a choice
/// someone made, and never matches.
func namesNothing(_ configuration: Data) throws -> Bool {
    try PropertyLists.decode(configuration).values.allSatisfy { value in
        switch value {
        case let list as [Any]: list.isEmpty
        case let dictionary as [String: Any]: dictionary.isEmpty
        case let text as String: text.isEmpty
        default: false
        }
    }
}

/// Whether a service has no DNS servers anyone chose: no configuration, or
/// one that names nothing. On a service Remap owns, that means Remap's
/// configuration was lost, as a macOS upgrade's migration loses it, and
/// nothing replaced it, so Remap may write over it whatever the prior state
/// was (ADR-0044).
func holdsNoChoice(_ service: ObservedNetworkService) throws -> Bool {
    guard service.enabled else { return false }
    guard let configuration = service.configuration else { return true }
    return try namesNothing(configuration)
}

func holdsInstalledConfiguration(
    _ service: ObservedNetworkService,
    record: DNSServiceRecord
) throws -> Bool {
    try persistedMatches(service, configuration: record.installedConfiguration, enabled: true)
}

func holdsPriorConfiguration(
    _ service: ObservedNetworkService,
    record: DNSServiceRecord
) throws -> Bool {
    try persistedMatches(
        service,
        configuration: record.priorConfiguration,
        enabled: record.priorEnabled ?? true
    )
}
