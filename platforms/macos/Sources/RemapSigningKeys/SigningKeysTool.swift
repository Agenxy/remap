// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

enum SigningKeysOutcome: Equatable {
    case named
    /// Only the Keychain Access label differs; renaming raises no dialog.
    case labelDiffers(SigningKeyNames)
    /// A name macOS dialogs show differs; renaming asks the owner to approve it.
    case misnamed(SigningKeyNames)
    case renamed(SigningKeyNames)

    /// `check` exits 4 when only the label differs and 3 when a dialog name differs, so
    /// its caller can fix a label silently and tell the owner before anything else.
    var exitCode: Int32 {
        switch self {
        case .named, .renamed: 0
        case .misnamed: 3
        case .labelDiffers: 4
        }
    }
}

enum SigningKeysTool {
    static func run(_ command: SigningKeysCommand) throws -> SigningKeysOutcome {
        let key = try KeychainSigningKey.open(command)
        let plan = key.plan(for: command.identityName)
        let outcome = outcome(command, plan: plan, names: SigningKeyNames(label: key.label, entries: key.names))
        if command.action == .name, !plan.isUnchanged {
            try key.apply(plan, name: command.identityName)
        }
        return outcome
    }

    static func outcome(
        _ command: SigningKeysCommand,
        plan: SigningKeyNamePlan,
        names: SigningKeyNames
    ) -> SigningKeysOutcome {
        if plan.isUnchanged {
            return .named
        }
        if command.action == .name {
            return .renamed(names)
        }
        return plan.changesLabelOnly ? .labelDiffers(names) : .misnamed(names)
    }

    static func message(_ outcome: SigningKeysOutcome, name: String) -> String {
        let key = "The private key of the \"\(name)\" identity"
        return switch outcome {
        case .named:
            "\(key) already shows that name in Keychain Access and in macOS dialogs.\n"
        case let .labelDiffers(names):
            "\(key) \(names.labelClause(past: false)); macOS dialogs already call it \"\(name)\".\n"
        case let .misnamed(names):
            "\(key) \(names.labelClause(past: false)), and \(names.promptClause(past: false)).\n"
        case let .renamed(names):
            "Renamed the private key of the \"\(name)\" identity. It \(names.labelClause(past: true)), "
                + "and \(names.promptClause(past: true)). Both now show \"\(name)\".\n"
        }
    }
}
