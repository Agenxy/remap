// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import SystemConfiguration

/// Why macOS does not use Remap's DNS while the activation is on, as one
/// reading shows it. Status reports it so an activation that macOS bypasses
/// never reads as healthy (ADR-0044).
public enum ResolverHold: Equatable, Sendable {
    /// Another agent's DNS keeps Remap off the path, and Remap waits for it.
    case deferred(ResolverDeferral, serviceName: String?)
    /// Remap's configuration was lost and nothing replaced it; the
    /// supervisor takes it back on its next pass.
    case reclaiming
    /// The network is changing, as when it sleeps, rejoins, or moves to
    /// another service; Remap follows when it settles.
    case following

    /// The stable code status and logs carry.
    public var code: String {
        switch self {
        case let .deferred(deferral, _): deferral.code
        case .reclaiming: "E_RESOLVER_RECLAIMING"
        case .following: "E_RESOLVER_FOLLOWING"
        }
    }

    /// What it means and what brings Remap back, in plain words.
    public var meaning: String {
        switch self {
        case let .deferred(.dnsChangedElsewhere, serviceName):
            let network = serviceName ?? "this network"
            return "another app or setting chose other DNS servers for \(network). Remap answers "
                + "again when they are removed in System Settings › Network"
        case .deferred(.resolverHeldElsewhere, _):
            return "another app, such as a VPN, is handling DNS for this Mac. Remap answers "
                + "again when it lets go"
        case .reclaiming:
            return "macOS stopped using Remap's DNS a moment ago, and Remap is taking it back"
        case .following:
            return "the network is changing, and Remap follows it when it settles"
        }
    }
}

extension NativeResolverConfigurator {
    /// Why macOS does not use an active record, read without writing; nil
    /// while macOS uses Remap or the record is not active.
    func hold(record: ActivationRecord) throws -> ResolverHold? {
        guard record.payload.phase == .active else { return nil }
        let snapshot = try network.snapshot()
        guard snapshot.globalServers != [loopbackResolver] else { return nil }
        // The same decisions reconciliation makes, read without a write.
        let following = try foreignHold(record: record, snapshot: snapshot, carrier: resolverCarrier(snapshot))
        if case let .deferred(deferral, _)? = following {
            return .deferred(deferral, serviceName: nil)
        }
        let owned = record.payload.services.compactMap { service in
            snapshot.service(service.serviceID).map { (current: $0, record: service) }
        }
        guard owned.count == record.payload.services.count else { return .following }
        if try owned.contains(where: { try lostRemapsConfiguration($0.current, record: $0.record) }) {
            return .reclaiming
        }
        // With no resolver at all, the Mac is offline or between networks;
        // with another service carrying DNS, Remap hands over to it.
        guard !snapshot.globalServers.isEmpty else { return .following }
        let ownedIDs = Set(record.payload.services.map(\.serviceID))
        if case let .service(carrier) = resolverCarrier(snapshot), !ownedIDs.contains(carrier) {
            return .following
        }
        if try owned.allSatisfy({ try holdsInstalledConfiguration($0.current, record: $0.record) }) {
            // Remap's configuration is in place and another resolver wins
            // over it; reasserting refuses to fight it (ADR-0036).
            return .deferred(.resolverHeldElsewhere, serviceName: nil)
        }
        return .following
    }
}

extension SystemResolver {
    /// Why macOS does not use Remap's active DNS right now, with the
    /// network's own name where macOS has one (ADR-0044).
    public func hold(store: ActivationStore = .standard) throws -> ResolverHold? {
        guard let record = try activeRecord(store: store) else { return nil }
        let held = try NativeResolverConfigurator(network: SystemNetworkConfiguration(), store: store)
            .hold(record: record)
        guard case let .deferred(deferral, _)? = held,
              case let .dnsChangedElsewhere(serviceID) = deferral
        else {
            return held
        }
        return .deferred(deferral, serviceName: networkServiceName(serviceID))
    }

    /// The name the owner gave a network service, such as "Wi-Fi".
    private func networkServiceName(_ serviceID: String) -> String? {
        guard let preferences = try? makePreferences(),
              let service = SCNetworkServiceCopy(preferences, serviceID as CFString),
              let name = SCNetworkServiceGetName(service)
        else {
            return nil
        }
        return name as String
    }
}
