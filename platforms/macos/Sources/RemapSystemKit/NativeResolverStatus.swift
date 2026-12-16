// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// `remap-system status` data. The activation record's `payload` and `sha256`
/// keys are unchanged, so existing readers keep working; the last resolver
/// bypass is an added key, and the data stays `null` when there is neither an
/// activation nor any bypass evidence.
public struct NativeResolverStatus: Encodable, Sendable {
    public let record: ActivationRecord?
    public let bypass: ResolverBypassPayload?
    public let bypassError: String?
    /// The owner's deliberate turn-off, shown only while no activation exists.
    public private(set) var turnedOff: DNSTurnedOffPayload?
    public private(set) var turnedOffError: String?
    /// Why macOS does not use the active record right now (ADR-0044).
    public var hold: ResolverHold?

    public init(
        record: ActivationRecord?,
        bypassStore: ResolverBypassStore,
        turnedOffStore: DNSTurnedOffStore
    ) {
        self.init(record: record, bypassStore: bypassStore)
        guard record == nil else { return }
        do {
            turnedOff = try turnedOffStore.read()?.payload
        } catch {
            turnedOffError = String(describing: error)
        }
    }

    public init(record: ActivationRecord?, bypassStore: ResolverBypassStore) {
        let bypass: ResolverBypassPayload?
        let bypassError: String?
        do {
            bypass = try bypassStore.read()?.payload
            bypassError = nil
        } catch {
            // The diagnostic record never decides whether status can report
            // the activation; an unreadable one is shown, not fatal.
            bypass = nil
            bypassError = String(describing: error)
        }
        self.init(record: record, bypass: bypass, bypassError: bypassError)
    }

    init(
        record: ActivationRecord?,
        bypass: ResolverBypassPayload?,
        bypassError: String?,
        turnedOff: DNSTurnedOffPayload? = nil
    ) {
        self.record = record
        self.bypass = bypass
        self.bypassError = bypassError
        self.turnedOff = record == nil ? turnedOff : nil
    }

    enum CodingKeys: String, CodingKey {
        case payload
        case sha256
        case lastResolverBypass
        case lastResolverBypassError
        case dnsTurnedOff
        case dnsTurnedOffError
        case dnsHeld
    }

    private struct EncodedHold: Encodable {
        let reasonCode: String
        let meaning: String
    }

    public func encode(to encoder: Encoder) throws {
        let evidence = record != nil || bypass != nil || bypassError != nil
        guard evidence || turnedOff != nil || turnedOffError != nil else {
            var container = encoder.singleValueContainer()
            try container.encodeNil()
            return
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(record?.payload, forKey: .payload)
        try container.encodeIfPresent(record?.sha256, forKey: .sha256)
        try container.encodeIfPresent(bypass, forKey: .lastResolverBypass)
        try container.encodeIfPresent(bypassError, forKey: .lastResolverBypassError)
        try container.encodeIfPresent(turnedOff, forKey: .dnsTurnedOff)
        try container.encodeIfPresent(turnedOffError, forKey: .dnsTurnedOffError)
        try container.encodeIfPresent(
            hold.map { EncodedHold(reasonCode: $0.code, meaning: $0.meaning) },
            forKey: .dnsHeld
        )
    }

    /// The headline: on, falling back on its own, off on purpose, or never on.
    public func stateLines() -> [String] {
        if let record {
            guard record.payload.phase == .active else {
                return [
                    "Native DNS is falling back to ordinary DNS on its own and will re-arm",
                    "  Services \(record.payload.services.count)",
                    "  Version  \(record.payload.productVersion)"
                ]
            }
            let headline = hold.map { "Native DNS is on, but macOS is not using it: \($0.meaning) (\($0.code))" }
            return [
                headline ?? "Native DNS is active",
                "  Services \(record.payload.services.count)",
                "  Version  \(record.payload.productVersion)"
            ]
        }
        if let turnedOff {
            return [
                "Native DNS is \(turnedOff.statusLine)",
                "  Turn on  \(turnedOff.turnOnCommand)"
            ]
        }
        if let turnedOffError {
            return ["Native DNS is inactive; its turned-off record is unreadable: \(turnedOffError)"]
        }
        return ["Native DNS is not activated"]
    }

    /// Human lines describing the last fallback, empty when there was none.
    public func bypassLines() -> [String] {
        if let bypassError {
            return ["  Last fallback record unreadable: \(bypassError)"]
        }
        guard let bypass else { return [] }
        var lines = [
            "  Last fallback \(statusTimestamp(bypass.bypassedAtMilliseconds)) \(bypass.outcomeCode)",
            "    Reason      \(bypass.reasonCode), failing since "
                + statusTimestamp(bypass.failingSinceMilliseconds)
        ]
        if let meaning = bypassReasonMeaning(bypass.reasonCode) {
            lines.append("    Meaning     \(meaning)")
        }
        if let rearmed = bypass.rearmedAtMilliseconds {
            lines.append("    Re-armed    \(statusTimestamp(rearmed))")
        } else {
            lines.append("    Re-armed    not yet; the Mac uses ordinary DNS")
            if let required = bypass.rearmAfterHealthyMilliseconds {
                lines.append(
                    "    Next try    after \(statusDuration(required)) of continuous daemon health"
                )
            }
        }
        if bypass.releasePending, bypass.rearmedAtMilliseconds == nil {
            lines.append("    Release     pending; the next reconciliation retries it")
        }
        return lines
    }
}

/// Plain words for a reason whose code alone does not say what to check.
public func bypassReasonMeaning(_ code: String) -> String? {
    switch code {
    case upstreamUnansweredCode:
        "upstream DNS not answering; every resolver Remap forwards to stopped replying, "
            + "as a VPN's DNS leak protection causes when it blocks them"
    case resolverScopeCode:
        "several network services have their own DNS and macOS does not say which one it uses"
    case networkUnobservedCode:
        "the network exposed no usable DNS server, as while it is asleep, rejoining, or down"
    case "E_RESOLVER_CHANNEL":
        "remapd did not answer the resolver supervisor in time"
    default:
        nil
    }
}

private func statusTimestamp(_ milliseconds: UInt64) -> String {
    Date(timeIntervalSince1970: TimeInterval(milliseconds) / 1000).formatted(.iso8601)
}

/// Whole seconds, or milliseconds below one second.
private func statusDuration(_ milliseconds: UInt64) -> String {
    if milliseconds < 1000 {
        return "\(milliseconds) ms"
    }
    let seconds = (milliseconds + 500) / 1000
    return seconds == 1 ? "1 second" : "\(seconds) seconds"
}
