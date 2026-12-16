// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import RemapInstallKit
@testable import RemapLifecycleCLI
import Testing

@Test
func lifecycleCommandParserAcceptsTheDocumentedSurface() throws {
    #expect(try RemapLifecycleCLICommand.parse(["remap-lifecycle", "status"]) == .status(json: false))
    #expect(try RemapLifecycleCLICommand.parse(["remap-lifecycle", "--json", "recover"]) == .recover(json: true))
    #expect(try RemapLifecycleCLICommand.parse(["remap-lifecycle", "uninstall", "--json"]) == .uninstall(json: true))
    #expect(try RemapLifecycleCLICommand.parse(["remap-lifecycle", "--help"]) == .help)
}

@Test
func lifecycleCommandParserRejectsAmbiguousOrUnknownInput() {
    #expect(throws: RemapLifecycleCLIError.self) {
        try RemapLifecycleCLICommand.parse(["remap-lifecycle"])
    }
    #expect(throws: RemapLifecycleCLIError.self) {
        try RemapLifecycleCLICommand.parse(["remap-lifecycle", "status", "recover"])
    }
    #expect(throws: RemapLifecycleCLIError.self) {
        try RemapLifecycleCLICommand.parse(["remap-lifecycle", "delete"])
    }
    #expect(throws: RemapLifecycleCLIError.self) {
        try RemapLifecycleCLICommand.parse(["remap-lifecycle", "status", "--json", "--json"])
    }
}

@Test
func lifecycleApprovalRequiresAnInteractiveTerminal() throws {
    try RemapLifecycleCLIApproval.requireInteractive(true)
    #expect(throws: RemapLifecycleCLIError.approval(
        "mutating lifecycle commands require an interactive terminal"
    )) {
        try RemapLifecycleCLIApproval.requireInteractive(false)
    }
}

@Test
func lifecycleUserPresenceFailsClosed() async throws {
    try await RemapLifecycleUserPresence.authorize(evaluate: { true })
    await #expect(throws: RemapLifecycleCLIError.self) {
        try await RemapLifecycleUserPresence.authorize(evaluate: { false })
    }
    await #expect(throws: RemapLifecycleCLIError.self) {
        try await RemapLifecycleUserPresence.authorize(evaluate: {
            throw TestPresenceError()
        })
    }
}

private struct TestPresenceError: Error {}

@Test
func lifecycleOutputRemovesTerminalControls() {
    #expect(plain("safe\u{1B}[31m\ntext") == "safe?[31m?text")
    #expect(RemapLifecycleCLIOutput.help.contains("remap system status"))
    #expect(!RemapLifecycleCLIOutput.help.contains("--yes"))
    #expect(RemapLifecycleCLIOutput.help.contains("piped use cannot authorize"))
}

@Test
func lifecycleJSONErrorIsCanonicalAndBounded() throws {
    let data = try RemapLifecycleCLIErrorDocument.data(
        for: RemapLifecycleCLIError.approval("approval did not match")
    )
    let text = try #require(String(data: data, encoding: .utf8))

    let expected = #"{"error":{"category":"approval","hint":"Request a fresh preview and approve through "#
        + #"macOS authentication.","#
        + #""message":"approval did not match","retryable":false},"ok":false,"schemaVersion":1}"#
        + "\n"
    #expect(text == expected)
    #expect(data.count < 1024)
}

@Test
func lifecycleStatusNamesARehearsalInstallAndNothingElse() throws {
    func status(packageKind: String?) throws -> MacOSInstallerStatus {
        let kind = packageKind.map { #","packageKind":"\#($0)""# } ?? ""
        let document = """
        {"schemaVersion":1,"activeGenerationID":"0.2.0-abc",\
        "generations":[{"generationID":"0.2.0-abc","productVersion":"0.2.0"\(kind)},\
        {"generationID":"0.1.9-def","productVersion":"0.1.9"}],\
        "transactions":[],"services":[],\
        "dns":{"active":true,"configuredServiceCount":1,"effectiveRemapServiceCount":1}}
        """
        return try JSONDecoder().decode(MacOSInstallerStatus.self, from: Data(document.utf8))
    }
    let rehearsal = try RemapLifecycleCLIOutput.status(status(packageKind: "rehearsal"))
    #expect(rehearsal.contains("Remap is installed (0.2.0-abc).\nPackage: rehearsal install, not a release\n"))
    let development = try RemapLifecycleCLIOutput.status(status(packageKind: "development"))
    #expect(development.contains("Package: development install"))
    let release = try RemapLifecycleCLIOutput.status(status(packageKind: nil))
    #expect(!release.contains("Package:"))
    #expect(release.contains("Remap is installed (0.2.0-abc).\nGenerations: 2"))
}

@Test
func systemStatusTellsDNSOnFallbackOffOnPurposeAndNeverActivatedApart() throws {
    func status(active: Bool, configured: Int, turnedOff: Bool) throws -> MacOSInstallerStatus {
        let record = turnedOff ? #"""
        ,"dnsTurnedOff":{"command":"remap-system deactivate","ownerUID":501,"productVersion":"0.2.0",\#
        "schemaVersion":1,"turnedOffAtMilliseconds":1793409600000}
        """# : ""
        let json = #"""
        {"schemaVersion":1,"generations":[],"transactions":[],"services":[],\#
        "dns":{"active":\#(active),"configuredServiceCount":\#(configured),"effectiveRemapServiceCount":\#(
            active ? 1 : 0
        )}\#(record)}
        """#
        return try JSONDecoder().decode(MacOSInstallerStatus.self, from: Data(json.utf8))
    }
    #expect(try RemapLifecycleCLIOutput.dnsLine(status(active: true, configured: 1, turnedOff: false))
        == "active (1 effective service(s))")
    #expect(try RemapLifecycleCLIOutput.dnsLine(status(active: false, configured: 1, turnedOff: false))
        .hasPrefix("falling back to ordinary DNS on its own"))
    let off = try RemapLifecycleCLIOutput.dnsLine(status(active: false, configured: 0, turnedOff: true))
    #expect(off.hasPrefix("turned off by the owner at 2026-10-31T01:20Z (`remap-system deactivate`)"))
    #expect(off.contains("activate --owner-uid 501 --product-version 0.2.0"))
    #expect(try RemapLifecycleCLIOutput.dnsLine(status(active: false, configured: 0, turnedOff: false))
        == "not activated")
    // An older service sends no turned-off key and still decodes.
    #expect(try status(active: false, configured: 0, turnedOff: false).dnsTurnedOff == nil)
}

/// On 9 November the owner read "DNS: inactive" beside "Recovery needed: no"
/// and could not tell why lookups failed. A fallback now says why, in plain
/// words, and that it comes back by itself.
@Test
func systemStatusSaysWhyDNSIsFallingBack() throws {
    let json = #"""
    {"schemaVersion":1,"generations":[],"transactions":[],"services":[],\#
    "dns":{"active":false,"configuredServiceCount":1,"effectiveRemapServiceCount":0},\#
    "dnsFallback":{"reasonCode":"E_RESOLVER_SCOPE","meaning":"several network services have their own DNS \#
    and macOS does not say which one it uses","bypassedAtMilliseconds":1794268800000}}
    """#
    let status = try JSONDecoder().decode(MacOSInstallerStatus.self, from: Data(json.utf8))
    let line = RemapLifecycleCLIOutput.dnsLine(status)
    #expect(line.hasPrefix("falling back to ordinary DNS on its own since 2026-11-10T00:00:00Z: "))
    let reason = "several network services have their own DNS and macOS does not say which one it uses"
    #expect(line.contains("\(reason) (E_RESOLVER_SCOPE)"))
    #expect(line.hasSuffix("; Remap DNS comes back by itself when that clears"))
    #expect(!line.contains("remap-system"))
    // A reason Remap has no words for still names its stable code.
    let coded = RemapLifecycleCLIOutput.fallbackLine(
        MacOSInstallerDNSFallback(
            reasonCode: "E_RESOLVER_PLAN",
            meaning: nil,
            bypassedAtMilliseconds: 1_794_268_800_000
        )
    )
    #expect(coded.contains(": E_RESOLVER_PLAN; "))
    // An older service sends no fallback key and still decodes.
    #expect(RemapLifecycleCLIOutput.fallbackLine(nil)
        == "falling back to ordinary DNS on its own; Remap DNS comes back by itself when that clears")
}

/// On 15 December the owner read "DNS: active" beside "Recovery needed: no"
/// for almost four hours while macOS used none of Remap's names. An
/// activation that macOS bypasses now says so, why, and what brings it back.
@Test
func systemStatusNeverCallsABypassedActivationActive() throws {
    let json = #"""
    {"schemaVersion":1,"generations":[],"transactions":[],"services":[],\#
    "dns":{"active":true,"configuredServiceCount":1,"effectiveRemapServiceCount":0},\#
    "dnsHeld":{"reasonCode":"E_RESOLVER_DNS_CHANGED_ELSEWHERE","meaning":"another app or setting chose other \#
    DNS servers for Wi-Fi. Remap answers again when they are removed in System Settings › Network"}}
    """#
    let status = try JSONDecoder().decode(MacOSInstallerStatus.self, from: Data(json.utf8))
    let line = RemapLifecycleCLIOutput.dnsLine(status)
    #expect(line.hasPrefix("on, but macOS is not using it: another app or setting chose other DNS servers for Wi-Fi."))
    #expect(line.hasSuffix("System Settings › Network (E_RESOLVER_DNS_CHANGED_ELSEWHERE)"))
    #expect(!line.contains("active ("))
}
