// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

enum SigningKeysOutcome: Equatable {
    case named
    case misnamed(String)
    case renamed(String)

    /// `check` exits 3 for a misnamed key, so its caller can tell the owner before
    /// asking macOS to change anything.
    var exitCode: Int32 {
        switch self {
        case .named, .renamed: 0
        case .misnamed: 3
        }
    }
}

enum SigningKeysTool {
    static func run(_ command: SigningKeysCommand) throws -> SigningKeysOutcome {
        let key = try KeychainSigningKey.open(command)
        let plan = key.plan(for: command.identityName)
        let outcome = outcome(command, plan: plan, names: key.names, label: key.label)
        if command.action == .name, !plan.isUnchanged {
            try key.apply(plan, name: command.identityName)
        }
        return outcome
    }

    static func outcome(
        _ command: SigningKeysCommand,
        plan: SigningKeyNamePlan,
        names: [KeyAccessEntry],
        label: String?
    ) -> SigningKeysOutcome {
        if plan.isUnchanged {
            return .named
        }
        let current = SigningKeyNamePlan.currentNames(label: label, entries: names)
            .map { "\"\($0)\"" }
            .joined(separator: ", ")
        return command.action == .check ? .misnamed(current) : .renamed(current)
    }

    static func message(_ outcome: SigningKeysOutcome, name: String) -> String {
        switch outcome {
        case .named:
            "The key of \"\(name)\" is named after it.\n"
        case let .misnamed(current):
            "The key of \"\(name)\" is named \(current), not after its identity.\n"
        case let .renamed(current):
            "Named the key of \"\(name)\" after it; it was named \(current).\n"
        }
    }
}
