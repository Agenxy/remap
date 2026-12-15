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

    static func plan(name: String, label: String?, entries: [KeyAccessEntry]) -> Self {
        let renamed = entries.indices.filter { index in
            let entry = entries[index]
            return entry.description != name
                && dataAuthorizations.isDisjoint(with: entry.authorizations)
        }
        return Self(relabel: label != name, renamedEntries: renamed)
    }

    /// Every name the owner would see today, for a report that says what was wrong.
    static func currentNames(label: String?, entries: [KeyAccessEntry]) -> [String] {
        var names: [String] = []
        for entry in entries where dataAuthorizations.isDisjoint(with: entry.authorizations) {
            if !names.contains(entry.description) {
                names.append(entry.description)
            }
        }
        return [label ?? "(no label)"] + names
    }
}
