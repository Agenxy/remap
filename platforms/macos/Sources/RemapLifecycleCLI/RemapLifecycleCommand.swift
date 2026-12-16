// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation
import RemapInstallKit
import RemapLifecycleKit
import RemapSystemKit

enum RemapLifecycleCLICommand: Equatable {
    case help
    case recover(json: Bool)
    case status(json: Bool)
    case uninstall(json: Bool)

    static func parse(_ arguments: [String]) throws -> Self {
        guard arguments.count <= 3,
              arguments.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 && !$0.contains("\0") })
        else {
            throw RemapLifecycleCLIError.usage("too many or invalid arguments")
        }
        let values = Array(arguments.dropFirst())
        let json = values.contains("--json")
        guard values.count(where: { $0 == "--json" }) <= 1 else {
            throw RemapLifecycleCLIError.usage("--json may be used only once")
        }
        let commands = values.filter { $0 != "--json" }
        guard commands.count == 1 else {
            throw RemapLifecycleCLIError.usage("choose status, recover, or uninstall")
        }
        switch commands[0] {
        case "help", "--help", "-h":
            guard !json else {
                throw RemapLifecycleCLIError.usage("help does not use --json")
            }
            return .help
        case "recover": return .recover(json: json)
        case "status": return .status(json: json)
        case "uninstall": return .uninstall(json: json)
        default:
            throw RemapLifecycleCLIError.usage("unknown command: \(plain(commands[0]))")
        }
    }
}

enum RemapLifecycleCLIError: Error, Equatable {
    case approval(String)
    case integrity(String)
    case usage(String)
}

enum RemapLifecycleCLIApproval {
    static func requireInteractive(_ interactive: Bool) throws {
        guard interactive else {
            throw RemapLifecycleCLIError.approval(
                "mutating lifecycle commands require an interactive terminal"
            )
        }
    }
}

enum RemapLifecycleCLIOutput {
    static let help = """
    Manage the installed Remap service.

    Usage:
      remap system status [--json]
      remap system recover [--json]
      remap system uninstall [--json]

    Commands:
      status      Show the installed generation, services, and DNS state.
      recover     Review and repair an interrupted Remap lifecycle operation.
      uninstall   Review and remove the installed Remap product.

    Mutating commands show every planned change and require macOS user
    authentication. Text input and piped use cannot authorize a change.
    """

    static func status(_ status: MacOSInstallerStatus) -> String {
        let installation = status.activeGenerationID.map { "installed (\($0))" } ?? "not installed"
        let loaded = status.services.count(where: \ .loaded)
        let recovery = status.transactions.count(where: \ .recoveryRequired)
        // A release or a source build records no kind, and says nothing more.
        let kind = status.generations.first { $0.generationID == status.activeGenerationID }?.packageKind
        let package = kind.map { "Package: \($0.installDescription)\n" } ?? ""
        return """
        Remap is \(installation).
        \(package)Generations: \(status.generations.count)
        Services: \(loaded) of \(status.services.count) loaded
        DNS: \(dnsLine(status))
        Recovery needed: \(recovery == 0 ? "no" : "yes (\(recovery))")
        """
    }

    /// On, falling back on its own, off on purpose, or never on (ADR-0036).
    static func dnsLine(_ status: MacOSInstallerStatus) -> String {
        let dns = status.dns
        if dns.active {
            if let held = status.dnsHeld {
                // On, but bypassed: never a green line (ADR-0044).
                return "on, but macOS is not using it: \(plain(held.meaning)) (\(held.reasonCode))"
            }
            return "active (\(dns.effectiveRemapServiceCount) effective service(s))"
        }
        if dns.configuredServiceCount > 0 {
            return fallbackLine(status.dnsFallback)
        }
        if let turnedOff = status.dnsTurnedOff {
            return "\(turnedOff.statusLine); turn it on with \(turnedOff.turnOnCommand)"
        }
        return "not activated"
    }

    /// A fallback says why, in plain words where Remap has them, and that it
    /// comes back by itself, so it never reads as a fault the owner must fix.
    static func fallbackLine(_ fallback: MacOSInstallerDNSFallback?) -> String {
        let head = "falling back to ordinary DNS on its own"
        let tail = "Remap DNS comes back by itself when that clears"
        guard let fallback else {
            return "\(head); \(tail)"
        }
        let since = Date(timeIntervalSince1970: TimeInterval(fallback.bypassedAtMilliseconds) / 1000)
            .formatted(.iso8601)
        let reason = fallback.meaning.map { "\($0) (\(fallback.reasonCode))" } ?? fallback.reasonCode
        return "\(head) since \(since): \(plain(reason)); \(tail)"
    }

    static func preview(title: String, effects: [String]) -> String {
        let lines = effects.map { "  - \(plain($0))" }.joined(separator: "\n")
        return effects.isEmpty ? "\(title): no changes are needed." : "\(title):\n\(lines)"
    }
}

struct RemapLifecycleCLIErrorDocument: Encodable {
    let schemaVersion: UInt32 = 1
    let ok = false
    let error: RemapLifecycleDiagnostic

    static func data(for value: any Error) throws -> Data {
        let diagnostic: RemapLifecycleDiagnostic
        if let remote = value as? RemapLifecycleRemoteError {
            diagnostic = remote.diagnostic
        } else if let local = value as? RemapLifecycleCLIError {
            let category: RemapLifecycleDiagnosticCategory
            let message: String
            let hint: String
            switch local {
            case let .approval(detail):
                category = .approval
                message = detail
                hint = "Request a fresh preview and approve through macOS authentication."
            case let .integrity(detail):
                category = .integrity
                message = detail
                hint = "Run remap system status, then retry or recover."
            case let .usage(detail):
                category = .unsupported
                message = detail
                hint = "Run remap system --help."
            }
            diagnostic = RemapLifecycleDiagnostic(
                category: category,
                message: message,
                hint: hint,
                retryable: false
            )
        } else {
            diagnostic = RemapLifecycleDiagnostic(
                category: .internalFailure,
                message: String(describing: value),
                hint: "Run remap system status, then retry or recover.",
                retryable: false
            )
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(Self(error: diagnostic))
        data.append(0x0A)
        return data
    }
}

func plain(_ value: String) -> String {
    String(value.unicodeScalars.map { scalar in
        if CharacterSet.controlCharacters.contains(scalar) {
            return "?"
        }
        return Character(scalar)
    })
}
