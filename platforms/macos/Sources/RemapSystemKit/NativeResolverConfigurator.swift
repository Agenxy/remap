// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// What the current network asks of an activation (ADR-0024, ADR-0036).
enum ResolverNetworkDecision: Equatable, Sendable {
    /// The recorded service carries DNS; reconcile as before.
    case recorded
    /// One other service carries DNS; hand the activation over to it.
    case handoff(serviceID: String, upstreams: [String])
    /// Another agent's DNS holds the resolver macOS uses; write nothing.
    case deferred(ResolverDeferral, adopted: DNSPlan?)
}

/// Follows the single service that carries DNS and restores every service
/// Remap changed, using only compare-and-set SystemConfiguration effects.
struct NativeResolverConfigurator: Sendable {
    let network: any NativeNetworkConfiguring
    let store: any ActivationRecordStoring
    var verificationTimeout: TimeInterval = 3
    var verificationInterval: TimeInterval = 0.05

    /// Follows the resolver macOS actually uses (ADR-0036). Another agent's
    /// DNS ahead of Remap's own configuration defers to that agent. Otherwise
    /// the services with a usable resolver are counted: none is an unobserved
    /// network; one is either the recorded service or the target of a
    /// handoff; and several are followed only when the global resolver names
    /// which of them macOS uses, and refused as split DNS when it does not.
    func decide(record: ActivationRecord) throws -> ResolverNetworkDecision {
        try record.verify()
        let snapshot = try network.snapshot()
        let carrier = resolverCarrier(snapshot)
        if case let .deferred(reason, adopted)? = try foreignHold(
            record: record,
            snapshot: snapshot,
            carrier: carrier
        ) {
            return .deferred(reason, adopted: adopted)
        }
        if record.payload.phase == .prepared, carrier == .outsidePreferences {
            // Re-arming could not put Remap ahead of a resolver it cannot
            // configure, so nothing is written until that one lets go.
            return .deferred(.resolverHeldElsewhere, adopted: nil)
        }
        let usable = try usableServices(snapshot: snapshot, record: record)
        guard !usable.isEmpty else {
            throw ResolverError.noUsableUpstream
        }
        let only = try carryingService(usable: usable, carrier: carrier, record: record, snapshot: snapshot)
        let recordedIDs = record.payload.services.map(\.serviceID)
        if recordedIDs == [only.serviceID], record.payload.handoffTargetServiceID == nil {
            return .recorded
        }
        return .handoff(serviceID: only.serviceID, upstreams: only.upstreams)
    }

    /// The one usable service that carries DNS. With several, the global
    /// resolver decides: loopback keeps the recorded service that holds
    /// Remap's configuration, and a service's own resolver selects it.
    private func carryingService(
        usable: [(serviceID: String, upstreams: [String])],
        carrier: ResolverCarrier,
        record: ActivationRecord,
        snapshot: NetworkSnapshot
    ) throws -> (serviceID: String, upstreams: [String]) {
        if usable.count == 1 {
            return usable[0]
        }
        let chosen: String? = switch carrier {
        case .remap:
            try armedServiceID(record: record, snapshot: snapshot)
        case let .service(serviceID):
            serviceID
        case .outsidePreferences, .unattributed:
            nil
        }
        guard let chosen, let carrying = usable.first(where: { $0.serviceID == chosen }) else {
            throw ResolverError.unsupportedResolverScope(usable.count)
        }
        return carrying
    }

    /// The one service an unmoved record owns, when it holds Remap's
    /// configuration.
    private func armedServiceID(record: ActivationRecord, snapshot: NetworkSnapshot) throws -> String? {
        guard record.payload.handoffTargetServiceID == nil,
              record.payload.services.count == 1,
              let owned = record.payload.services.first,
              let current = snapshot.service(owned.serviceID)
        else {
            return nil
        }
        return try holdsInstalledConfiguration(current, record: owned) ? owned.serviceID : nil
    }

    /// Moves the activation to `target`, which must be the single usable
    /// service. Each step is durable before the next begins, and every step
    /// can be repeated, so an interruption anywhere is completed by the next
    /// reconciliation:
    ///
    /// 1. every owned service is checked for a user change, before anything;
    /// 2. the target's prior configuration is captured into the record, which
    ///    now lists the service being left and the target;
    /// 3. the daemon accepts the target's complete plan (`publish`);
    /// 4. in one commit the service being left returns to its captured prior
    ///    state and the target is pointed at loopback;
    /// 5. the effective configuration is verified; and
    /// 6. the record converges to the target alone.
    func handOff(
        record: ActivationRecord,
        to target: String,
        upstreams: [String],
        publish: (DNSPlan) throws -> Void
    ) throws -> ActivationRecord {
        try record.verify()
        let identity = try record.activationIdentifier()
        let snapshot = try network.snapshot()
        guard let observedTarget = snapshot.service(target) else {
            throw ResolverError.noUsableUpstream
        }
        let services = try handoffServices(
            record: record,
            target: observedTarget,
            upstreams: upstreams,
            snapshot: snapshot
        )
        let plan = try validatedPlan([DNSServicePlan(serviceID: target, upstreams: upstreams)])
        let handoff = try ActivationRecord(payload: record.payload.replacing(
            services: services,
            phase: .active,
            activationID: identity,
            handoffTargetServiceID: target
        ))
        if handoff != record {
            try store.replace(handoff)
        }
        try publish(plan)
        try network.preflightLoopback(ownerUID: record.payload.ownerUID)
        try network.commit(handoffChanges(services: services, target: target, snapshot: snapshot))
        try awaitConfiguration { current in
            try handoffApplied(services: services, target: target, snapshot: current)
        }
        guard let targetRecord = services.first(where: { $0.serviceID == target }) else {
            throw ResolverError.invalidActivationRecord
        }
        let converged = try ActivationRecord(payload: record.payload.replacing(
            services: [targetRecord],
            phase: .active,
            activationID: identity,
            handoffTargetServiceID: nil
        ))
        try store.replace(converged)
        return converged
    }

    /// The recorded service's plan from one snapshot, as `reconciliationPlan`
    /// derives it from live SystemConfiguration reads.
    func recordedPlan(record: ActivationRecord) throws -> DNSPlan {
        try record.verify()
        let snapshot = try network.snapshot()
        let usable = try usableServices(snapshot: snapshot, record: record)
        let services = try record.payload.services.map { service in
            guard let upstreams = usable.first(where: { $0.serviceID == service.serviceID })?.upstreams
            else {
                throw ResolverError.noUsableUpstream
            }
            return DNSServicePlan(serviceID: service.serviceID, upstreams: upstreams)
        }
        return try validatedPlan(services)
    }

    /// Hands the activation over when a different service now carries DNS,
    /// or defers to another agent's DNS; `.recorded` otherwise. The record is
    /// the one the caller reconciled, so its identity is the one published.
    func handOffIfNeeded(
        record: ActivationRecord,
        publish: (DNSPlan) throws -> Void
    ) throws -> ResolverFollowing {
        switch try decide(record: record) {
        case .recorded:
            return .recorded
        case let .deferred(reason, adopted):
            return .deferred(reason, adopted: adopted)
        case let .handoff(target, upstreams):
            _ = try handOff(record: record, to: target, upstreams: upstreams, publish: publish)
            return .handedOff(DNSPlan(services: [DNSServicePlan(serviceID: target, upstreams: upstreams)]))
        }
    }

    /// Applies a prepared activation after the daemon has accepted the
    /// matching forwarding plan.
    ///
    /// The record is rewritten active before any service is pointed at
    /// loopback, so at every moment it lists each service that may hold
    /// Remap's configuration, as a handoff record does. A failure after that
    /// restores those services and returns the record to prepared. When the
    /// restore fails too, its error is thrown and the record stays active,
    /// which deactivation, safe bypass, and reconciliation all restore by
    /// compare-and-restore; it is never left prepared over loopback.
    func commitPrepared() throws -> ActivationRecord {
        let prepared = try store.read()
        try prepared.verify()
        guard prepared.payload.phase == .prepared else {
            throw ResolverError.invalidActivationRecord
        }
        try network.preflightLoopback(ownerUID: prepared.payload.ownerUID)
        let services = prepared.payload.services
        let changes = try installation(services: services, snapshot: network.snapshot())
        let active = try ActivationRecord(payload: prepared.payload.withPhase(.active))
        try store.replace(active)
        do {
            try network.commit(changes)
        } catch {
            try rollBackFailedCommit(to: prepared)
            throw error
        }
        do {
            try awaitConfiguration { current in
                try installationApplied(services: services, snapshot: current)
            }
            return active
        } catch {
            // The commit applied, but another agent's DNS layered above
            // Remap's configuration holds the resolver macOS uses. Restoring
            // now would write against that agent at every re-arm; the active
            // record already lists what is installed, so it is kept (ADR-0036).
            if try heldAfterCommit(services: services) {
                throw ResolverDeferral.resolverHeldElsewhere
            }
            try rollBackFailedCommit(to: prepared)
            throw error
        }
    }

    /// Points an active record's services at Remap again where its
    /// configuration was lost and nothing anyone chose replaced it, in one
    /// compare-and-set commit and without passing through the prior state,
    /// which another resolver could keep from ever verifying. When the
    /// commit applies but another resolver still wins over it, the record
    /// stays active over Remap's configuration and the deferral says so: the
    /// next pass writes nothing (ADR-0036, ADR-0044).
    func reinstallActive(record: ActivationRecord) throws {
        // A deactivation since the record was loaded removed or changed it;
        // pointing a service at Remap now would leave loopback DNS with no
        // record to restore it.
        let current = try store.read()
        try current.verify()
        guard current == record, current.payload.phase == .active else {
            throw ResolverError.invalidActivationRecord
        }
        let services = record.payload.services
        try network.preflightLoopback(ownerUID: record.payload.ownerUID)
        let snapshot = try network.snapshot()
        // Under an active record only Remap's configuration or a lost one is
        // written over, never a prior state with servers in it.
        let refused = try services.compactMap { service -> String? in
            guard let observed = snapshot.service(service.serviceID) else { return service.serviceID }
            let writable = try holdsInstalledConfiguration(observed, record: service) || holdsNoChoice(observed)
            return writable ? nil : service.serviceID
        }
        guard refused.isEmpty else {
            throw ResolverError.configurationConflict(refused.sorted())
        }
        try network.commit(installation(services: services, snapshot: snapshot))
        do {
            try awaitConfiguration { current in
                try installationApplied(services: services, snapshot: current)
            }
        } catch {
            let snapshot = try network.snapshot()
            let installed = try services.allSatisfy { service in
                guard let current = snapshot.service(service.serviceID) else { return false }
                return try holdsInstalledConfiguration(current, record: service)
            }
            guard installed else { throw error }
            throw ResolverDeferral.resolverHeldElsewhere
        }
    }

    /// Restores every owned service that still holds Remap's configuration,
    /// refusing all restoration when any owned service was changed by the
    /// user, then retains the activation as prepared or removes it.
    func restoreOrdinaryDNS(retainPreparedRecord: Bool) throws {
        let record = try store.read()
        if record.payload.phase == .prepared {
            if !retainPreparedRecord {
                try store.remove()
            }
            return
        }
        try restoreOwnedServices(record.payload.services)
        if retainPreparedRecord {
            try store.replace(ActivationRecord(payload: record.payload.withPhase(.prepared)))
        } else {
            try store.remove()
        }
    }

    /// Undoes a commit that failed after its record was written active. A
    /// prepared record must describe ordinary DNS, so it is written back only
    /// once no owned service can still hold Remap's configuration: either the
    /// commit never reached one, or the restore has been verified.
    private func rollBackFailedCommit(to prepared: ActivationRecord) throws {
        let services = prepared.payload.services
        let snapshot = try network.snapshot()
        let mayHoldRemap = try services.contains { service in
            guard let current = snapshot.service(service.serviceID) else { return true }
            return try holdsInstalledConfiguration(current, record: service)
        }
        if mayHoldRemap {
            try restoreOwnedServices(services)
        }
        try store.replace(prepared)
    }

    /// One compare-and-set change pointing every owned service at Remap. Every
    /// owned service must be present and hold either Remap's configuration or
    /// its captured prior state; any other state is a user change.
    private func installation(
        services: [DNSServiceRecord],
        snapshot: NetworkSnapshot
    ) throws -> [ServiceConfigurationChange] {
        guard services.allSatisfy({ snapshot.service($0.serviceID) != nil }) else {
            throw ResolverError.invalidActivationRecord
        }
        let conflicts = try conflictingServices(services, snapshot: snapshot)
        guard conflicts.isEmpty else {
            throw ResolverError.configurationConflict(conflicts.sorted())
        }
        return services.compactMap { service in
            snapshot.service(service.serviceID).map { current in
                ServiceConfigurationChange(
                    serviceID: service.serviceID,
                    expectedConfiguration: current.configuration,
                    expectedEnabled: current.enabled,
                    configuration: service.installedConfiguration,
                    enabled: true
                )
            }
        }
    }

    private func installationApplied(
        services: [DNSServiceRecord],
        snapshot: NetworkSnapshot
    ) throws -> Bool {
        guard snapshot.globalServers == [loopbackResolver] else { return false }
        return try services.allSatisfy { service in
            guard let current = snapshot.service(service.serviceID) else { return false }
            return try holdsInstalledConfiguration(current, record: service)
        }
    }

    /// Restores every owned service that holds Remap's configuration and
    /// waits until each holds its captured prior state, refusing all of them
    /// when any owned service was changed by the user.
    private func restoreOwnedServices(_ services: [DNSServiceRecord]) throws {
        let snapshot = try network.snapshot()
        let conflicts = try conflictingServices(services, snapshot: snapshot)
        guard conflicts.isEmpty else {
            throw ResolverError.configurationConflict(conflicts.sorted())
        }
        let changes = try services.compactMap { service -> ServiceConfigurationChange? in
            // Remap's configuration, or nothing anyone chose where it was
            // lost, goes back to the captured prior state (ADR-0044).
            guard let current = snapshot.service(service.serviceID),
                  try holdsInstalledConfiguration(current, record: service)
                  || (holdsNoChoice(current) && !holdsPriorConfiguration(current, record: service))
            else {
                return nil
            }
            return restoration(service, from: current)
        }
        try network.commit(changes)
        try awaitConfiguration { current in
            try restorationApplied(services: services, snapshot: current)
        }
    }

    private func usableServices(
        snapshot: NetworkSnapshot,
        record: ActivationRecord
    ) throws -> [(serviceID: String, upstreams: [String])] {
        let recorded = Dictionary(uniqueKeysWithValues: record.payload.services.map {
            ($0.serviceID, $0)
        })
        return snapshot.services.compactMap { service in
            let upstreams = if let owned = recorded[service.serviceID] {
                resolverUpstreams(
                    effectiveServers: service.effectiveServers,
                    dhcpServers: service.dhcpServers,
                    capturedUpstreams: owned.upstreams,
                    capturedNetworkSignature: owned.networkSignature,
                    currentNetworkSignature: service.networkSignature
                )
            } else {
                stableUnique((service.effectiveServers ?? []).filter(isUsableUpstream))
            }
            return upstreams.isEmpty ? nil : (service.serviceID, upstreams)
        }
    }

    /// The owned services for a handoff record, with the target captured
    /// fresh unless it already holds Remap's configuration, whose captured
    /// prior state is then the one to keep.
    private func handoffServices(
        record: ActivationRecord,
        target: ObservedNetworkService,
        upstreams: [String],
        snapshot: NetworkSnapshot
    ) throws -> [DNSServiceRecord] {
        var services = record.payload.services
        let leaving = services.filter { $0.serviceID != target.serviceID }
        // A service Remap may have changed but cannot now see could still
        // point at loopback, so it is never dropped from the record unseen.
        let unseen = leaving.map(\.serviceID).filter { snapshot.service($0) == nil }
        let conflicts = try conflictingServices(leaving, snapshot: snapshot) + unseen
        guard conflicts.isEmpty else {
            throw ResolverError.configurationConflict(conflicts.sorted())
        }
        if let index = services.firstIndex(where: { $0.serviceID == target.serviceID }) {
            if try !holdsInstalledConfiguration(target, record: services[index]) {
                services[index] = try capturedService(target, upstreams: upstreams)
            }
        } else {
            guard services.count < maximumOwnedServices else {
                throw ResolverError.invalidActivationRecord
            }
            try services.append(capturedService(target, upstreams: upstreams))
        }
        return services
    }

    private func handoffChanges(
        services: [DNSServiceRecord],
        target: String,
        snapshot: NetworkSnapshot
    ) throws -> [ServiceConfigurationChange] {
        try services.compactMap { service in
            guard let current = snapshot.service(service.serviceID) else {
                return nil
            }
            let installed = try holdsInstalledConfiguration(current, record: service)
            if service.serviceID == target {
                return installed ? nil : ServiceConfigurationChange(
                    serviceID: service.serviceID,
                    expectedConfiguration: current.configuration,
                    expectedEnabled: current.enabled,
                    configuration: service.installedConfiguration,
                    enabled: true
                )
            }
            // A leaving service gets its prior state back, from Remap's
            // configuration or from nothing anyone chose (ADR-0044).
            let lost = try holdsNoChoice(current) && !holdsPriorConfiguration(current, record: service)
            return installed || lost ? restoration(service, from: current) : nil
        }
    }

    private func handoffApplied(
        services: [DNSServiceRecord],
        target: String,
        snapshot: NetworkSnapshot
    ) throws -> Bool {
        guard snapshot.globalServers == [loopbackResolver] else { return false }
        return try services.allSatisfy { service in
            guard let current = snapshot.service(service.serviceID) else {
                return service.serviceID != target
            }
            return service.serviceID == target
                ? try holdsInstalledConfiguration(current, record: service)
                : try !holdsInstalledConfiguration(current, record: service)
        }
    }

    private func restorationApplied(
        services: [DNSServiceRecord],
        snapshot: NetworkSnapshot
    ) throws -> Bool {
        let restored = try services.allSatisfy { service in
            guard let current = snapshot.service(service.serviceID) else { return false }
            return try holdsPriorConfiguration(current, record: service)
        }
        guard restored else { return false }
        return try restoredGlobalResolverMatches(services, snapshot: snapshot)
    }

    private func conflictingServices(
        _ services: [DNSServiceRecord],
        snapshot: NetworkSnapshot
    ) throws -> [String] {
        try services.compactMap { service in
            guard let current = snapshot.service(service.serviceID) else { return nil }
            let installed = try holdsInstalledConfiguration(current, record: service)
            let prior = try holdsPriorConfiguration(current, record: service)
            return try installed || prior || holdsNoChoice(current) ? nil : service.serviceID
        }
    }

    private func restoration(
        _ service: DNSServiceRecord,
        from current: ObservedNetworkService
    ) -> ServiceConfigurationChange {
        ServiceConfigurationChange(
            serviceID: service.serviceID,
            expectedConfiguration: current.configuration,
            expectedEnabled: current.enabled,
            configuration: service.priorConfiguration,
            enabled: service.priorEnabled ?? true
        )
    }

    private func awaitConfiguration(_ applied: (NetworkSnapshot) throws -> Bool) throws {
        let deadline = Date().addingTimeInterval(verificationTimeout)
        while true {
            if try applied(network.snapshot()) {
                return
            }
            guard Date() < deadline else {
                throw ResolverError.preferences("verify the effective DNS configuration")
            }
            Thread.sleep(forTimeInterval: verificationInterval)
        }
    }
}

/// Captures a service's exact current DNS state before Remap changes it.
/// A configuration that already points at loopback is not a prior state
/// Remap may restore, so it is refused rather than recorded.
func capturedService(
    _ service: ObservedNetworkService,
    upstreams: [String]
) throws -> DNSServiceRecord {
    let prior = try service.configuration.map(PropertyLists.decode)
    if serverAddresses(from: prior ?? [:]).contains(where: { !isUsableUpstream($0) }) {
        throw ResolverError.configurationConflict([service.serviceID])
    }
    return try DNSServiceRecord(
        serviceID: service.serviceID,
        priorConfiguration: service.configuration,
        priorEnabled: service.enabled,
        installedConfiguration: PropertyLists.encode(installedConfiguration(from: prior)),
        upstreams: upstreams,
        networkSignature: service.networkSignature
    )
}

/// Whether the global resolver is the one restoring `services` leaves. The
/// caller has already proven every owned service holds its captured prior
/// configuration; this is only the global view.
func restoredGlobalResolverMatches(
    _ services: [DNSServiceRecord],
    snapshot: NetworkSnapshot
) throws -> Bool {
    // With no service connected, macOS publishes no global resolver, so an
    // empty one is the restored state and there is nothing to compare.
    let anyServiceUp = snapshot.services.contains { $0.effectiveServers != nil }
    if !anyServiceUp, snapshot.globalServers.isEmpty {
        return true
    }
    // Only a service that is up can be expected in the global resolver.
    let liveRecords = services.filter {
        snapshot.service($0.serviceID)?.effectiveServers != nil
    }
    return try restoredEffectiveServersMatch(liveRecords, effective: snapshot.globalServers)
}

let loopbackResolver = "127.0.0.1"
