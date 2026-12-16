// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Security

/// One entry of a keychain item's access control list, as far as naming goes.
struct KeyAccessEntry: Equatable {
    let authorizations: [String]
    let description: String
}

/// What must change so a private key is named after the identity it belongs to.
///
/// macOS shows two names for a key. Keychain Access lists it by its label, and every
/// "wants to use key …" dialog names it by the description of the access control list
/// entry that is asking. `security import` set both from where it read the archive, so a
/// key piped through standard input became "stdin", labelled "Imported Private Key".
struct SigningKeyNamePlan: Equatable {
    /// Whether the key's label differs from the identity's name.
    let relabel: Bool
    /// The positions of the access control list entries whose prompt name differs.
    let renamedEntries: [Int]

    /// Two entries carry data in the description field rather than a name: the
    /// partition list, a hex-encoded property list of which code may use the key without
    /// asking, and the integrity digest. Rewriting either would destroy it.
    static let dataAuthorizations: Set<String> = [
        kSecACLAuthorizationPartitionID as String,
        kSecACLAuthorizationIntegrity as String
    ]

    /// Nothing differs: the repair changes nothing and asks the owner for nothing.
    var isUnchanged: Bool {
        !relabel && renamedEntries.isEmpty
    }

    /// Whether the access control list must be rewritten, which macOS confirms with the
    /// owner. A label alone never needs that.
    var changesAccess: Bool {
        !renamedEntries.isEmpty
    }

    /// Only the Keychain Access label differs. Fixing that raises no dialog, so it is
    /// done even where nobody can answer one.
    var changesLabelOnly: Bool {
        relabel && renamedEntries.isEmpty
    }

    static func plan(name: String, label: String?, entries: [KeyAccessEntry]) -> Self {
        let renamed = entries.indices.filter { index in
            let entry = entries[index]
            return entry.description != name
                && dataAuthorizations.isDisjoint(with: entry.authorizations)
        }
        return Self(relabel: label != name, renamedEntries: renamed)
    }
}

/// The two names the owner sees for a key today, for a report that says what was wrong.
struct SigningKeyNames: Equatable {
    /// The label Keychain Access lists the key by, if it has one.
    let label: String?
    /// The distinct names macOS dialogs use for the key, in access control list order.
    let promptNames: [String]

    init(label: String?, entries: [KeyAccessEntry]) {
        var names: [String] = []
        for entry in entries where SigningKeyNamePlan.dataAuthorizations.isDisjoint(with: entry.authorizations) {
            if !names.contains(entry.description) {
                names.append(entry.description)
            }
        }
        self.label = label
        promptNames = names
    }

    /// What Keychain Access shows, as a clause: `is labelled "Imported Private Key" in
    /// Keychain Access`.
    func labelClause(past: Bool) -> String {
        guard let label else {
            return (past ? "had" : "has") + " no label in Keychain Access"
        }
        return (past ? "was" : "is") + " labelled \"\(label)\" in Keychain Access"
    }

    /// What macOS dialogs show, as a clause: `macOS dialogs call it "stdin"`.
    func promptClause(past: Bool) -> String {
        let named = promptNames.filter { !$0.isEmpty }.map { "\"\($0)\"" }
        let unnamed = past ? "gave it no name" : "give it no name"
        guard let last = named.last else {
            return "macOS dialogs " + unnamed
        }
        let alternatives = named.count == 1 ? last : named.dropLast().joined(separator: ", ") + " or " + last
        let called = (past ? "macOS dialogs called it " : "macOS dialogs call it ") + alternatives
        return promptNames.contains("") ? called + " or " + unnamed : called
    }
}
