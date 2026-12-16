// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
@testable import RemapSystemKit
import Testing

// ADR-0044. The macOS 27.4 upgrade migrated a Wi-Fi service whose DNS Remap
// owned from {"ServerAddresses": ["127.0.0.1"]} to {"ServerAddresses": []}.
// Remap had captured no DNS entity before activation, so the empty list
// matched neither its prior nor its installed configuration, and the
// supervisor deferred to "another agent" that did not exist for hours.

private let wifi = "wifi"
private let routerResolver = "192.168.1.1"

@Test
func aConfigurationThatNamesNothingIsTheSameAsNone() throws {
    #expect(try namesNothing(PropertyLists.encode(["ServerAddresses": [String]()])))
    #expect(try namesNothing(PropertyLists.encode([:])))
    #expect(try namesNothing(PropertyLists.encode(["ServerAddresses": [String](), "SearchDomains": [String]()])))
    #expect(try !namesNothing(PropertyLists.encode(["ServerAddresses": [routerResolver]])))
    #expect(try !namesNothing(PropertyLists.encode(["SearchDomains": ["example.test"]])))
    #expect(try !namesNothing(PropertyLists.encode(["ServerPort": 5353])))
    #expect(try !namesNothing(PropertyLists.encode(["DomainName": "example.test"])))
}

@Test
func aMacOSUpgradeThatEmptiesRemapsServiceIsRearmedNotDeferredTo() async throws {
    let mac = try ActivatedMac()
    #expect(mac.network.service(wifi)?.persisted != nil)
    // The upgrade's migration, exactly as MacMarine's preferences recorded it.
    try mac.network.userSets(wifi, servers: [])
    #expect(try mac.network.snapshot().globalServers == [routerResolver])
    let run = SupervisedMac(mac)

    try await eventually { (try? mac.network.loopbackServiceIDs()) == [wifi] }
    try await eventually { run.states().last == .ready }
    await run.stop()

    #expect(!run.states().contains(.deferred(code: "E_RESOLVER_DNS_CHANGED_ELSEWHERE")))
    #expect(try mac.network.snapshot().globalServers == [loopbackResolver])
    #expect(mac.store.current?.payload.phase == .active)
    #expect(try mac.store.current?.activationIdentifier() == mac.identity)
}

@Test
func deactivatingAfterTheUpgradeEmptiedTheServiceLeavesItAsMacOSLeftIt() throws {
    let mac = try ActivatedMac()
    try mac.network.userSets(wifi, servers: [])
    let migrated = mac.network.service(wifi)?.persisted

    try mac.configurator.restoreOrdinaryDNS(retainPreparedRecord: false)

    // Nothing of Remap's is left to remove, and an empty list is what the
    // owner had before Remap in every way macOS resolves.
    #expect(mac.network.service(wifi)?.persisted == migrated)
    #expect(try mac.network.snapshot().globalServers == [routerResolver])
    #expect(mac.store.current == nil)
}

@Test
func statusNamesWhyMacOSIsNotUsingAnActiveRecord() throws {
    let mac = try ActivatedMac()
    let record = try #require(mac.store.current)
    #expect(try mac.configurator.hold(record: record) == nil)

    // The upgrade's migration: nothing holds the resolver, so Remap takes it back.
    try mac.network.userSets(wifi, servers: [])
    #expect(try mac.configurator.hold(record: record) == .reclaiming)

    // Someone chose other servers: Remap waits, and says so.
    try mac.network.userSets(wifi, servers: ["10.0.0.243"])
    let changed = try #require(try mac.configurator.hold(record: record))
    #expect(changed == .deferred(.dnsChangedElsewhere(serviceID: wifi), serviceName: nil))
    #expect(changed.code == "E_RESOLVER_DNS_CHANGED_ELSEWHERE")
    #expect(changed.meaning.contains("System Settings › Network"))

    let held = try ActivatedMac()
    held.network.agentOverrides(wifi, servers: ["10.0.0.243"])
    let heldRecord = try #require(held.store.current)
    let vpn = try #require(try held.configurator.hold(record: heldRecord))
    #expect(vpn.code == "E_RESOLVER_HELD_ELSEWHERE")
    #expect(mac.network.commitCount == 0)
    #expect(held.network.commitCount == 0)
}

// The same migration on a Mac whose owner had set servers of their own before
// Remap: the empty list is still nothing anyone chose, so Remap takes DNS
// back, and turning Remap off puts the owner's servers back.
@Test
func anUpgradeThatEmptiesAServiceWithTheOwnersOwnServersIsRearmedToo() async throws {
    let mac = try ActivatedMac(priorServers: ["1.1.1.1"])
    try mac.network.userSets(wifi, servers: [])
    let run = SupervisedMac(mac)

    try await eventually { (try? mac.network.loopbackServiceIDs()) == [wifi] }
    try await eventually { run.states().last == .ready }
    await run.stop()
    #expect(!run.states().contains(.deferred(code: "E_RESOLVER_DNS_CHANGED_ELSEWHERE")))
    #expect(try mac.network.snapshot().globalServers == [loopbackResolver])

    try mac.network.userSets(wifi, servers: [])
    try mac.configurator.restoreOrdinaryDNS(retainPreparedRecord: false)
    let restored = try #require(mac.network.service(wifi)?.persisted)
    #expect(try serverAddresses(from: PropertyLists.decode(restored)) == ["1.1.1.1"])
    #expect(mac.store.current == nil)
}

@Test
func statusDoesNotPromiseAReclaimWhileAnotherResolverWinsOverRemaps() throws {
    // A VPN's resolver that no configured service accounts for, with
    // Remap's configuration in place: reasserting would refuse to fight it.
    let mac = try ActivatedMac()
    mac.network.update { $0.unattributedGlobal = ["100.100.100.100"] }
    let record = try #require(mac.store.current)
    #expect(try mac.configurator.hold(record: record) == .deferred(.resolverHeldElsewhere, serviceName: nil))

    // Wi-Fi is down and nothing else carries DNS: Remap follows when it settles.
    let asleep = try ActivatedMac()
    asleep.network.setUp(wifi, false)
    let asleepRecord = try #require(asleep.store.current)
    #expect(try asleep.configurator.hold(record: asleepRecord) == .following)
}

/// A VPN holds the resolver while Wi-Fi's DNS is emptied: Remap puts its own
/// configuration back once, never passes through the owner's servers, and
/// then waits for the VPN without writing again.
@Test
func anEmptiedServiceUnderAVPNIsReinstalledOnceAndThenWaitedOut() async throws {
    // MacMarine's own state, no DNS before Remap, and an owner's own servers.
    for prior in [nil, ["1.1.1.1"]] as [[String]?] {
        try await reinstalledOnceUnderAVPN(prior: prior)
    }
}

private func reinstalledOnceUnderAVPN(prior: [String]?) async throws {
    let mac = try ActivatedMac(priorServers: prior)
    try mac.network.userSets(wifi, servers: [])
    mac.network.update { $0.unattributedGlobal = ["100.100.100.100"] }
    let reconciler = mac.supervisingReconciler()

    await #expect(throws: ResolverDeferral.resolverHeldElsewhere) { try await reconciler.reconcile() }
    #expect(mac.network.commitCount == 1)
    #expect(try mac.network.loopbackServiceIDs() == [wifi])
    for _ in 0 ..< 5 {
        await #expect(throws: ResolverDeferral.resolverHeldElsewhere) { try await reconciler.reconcile() }
    }
    #expect(mac.network.commitCount == 1)
    let record = try #require(mac.store.current)
    #expect(record.payload.phase == .active)
    #expect(try mac.configurator.hold(record: record) == .deferred(.resolverHeldElsewhere, serviceName: nil))

    mac.network.update { $0.unattributedGlobal = nil }
    try await reconciler.reconcile()
    #expect(try mac.network.snapshot().globalServers == [loopbackResolver])
    #expect(mac.network.commitCount == 1)
}

@Test
func aDeactivationSinceTheRecordWasLoadedIsNeverWrittenOver() throws {
    let mac = try ActivatedMac(priorServers: ["1.1.1.1"])
    try mac.network.userSets(wifi, servers: [])
    let loaded = try #require(mac.store.current)
    // The owner deactivates between the supervisor loading the record and
    // putting Remap's configuration back.
    try mac.configurator.restoreOrdinaryDNS(retainPreparedRecord: false)
    let commits = mac.network.commitCount

    #expect(throws: (any Error).self) { try mac.configurator.reinstallActive(record: loaded) }
    #expect(mac.network.commitCount == commits)
    #expect(try mac.network.loopbackServiceIDs().isEmpty)
}
