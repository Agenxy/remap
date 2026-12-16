// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
@testable import RemapSigningKeys
import Security
import Testing

private let name = "Remap Release Installer"
private let partition = KeyAccessEntry(
    authorizations: [kSecACLAuthorizationPartitionID as String],
    description: "3c3f786d6c2076657273696f6e3d22312e30223f3e"
)
private let integrity = KeyAccessEntry(
    authorizations: [kSecACLAuthorizationIntegrity as String],
    description: "8e4a1c0b9f"
)

private func entries(named prompt: String) -> [KeyAccessEntry] {
    [
        KeyAccessEntry(
            authorizations: [
                kSecACLAuthorizationDecrypt as String,
                kSecACLAuthorizationSign as String
            ],
            description: prompt
        ),
        KeyAccessEntry(authorizations: [kSecACLAuthorizationEncrypt as String], description: prompt),
        KeyAccessEntry(authorizations: [kSecACLAuthorizationChangeACL as String], description: prompt),
        integrity,
        partition
    ]
}

@Suite("Signing key names")
struct SigningKeyNamePlanTests {
    @Test("a key already named after its identity is left alone")
    func unchanged() {
        let plan = SigningKeyNamePlan.plan(name: name, label: name, entries: entries(named: name))

        #expect(plan.isUnchanged)
        #expect(!plan.changesAccess)
    }

    @Test("a key imported through standard input is renamed in every prompt entry")
    func stdinKey() {
        let plan = SigningKeyNamePlan.plan(
            name: name,
            label: "Imported Private Key",
            entries: entries(named: "stdin")
        )

        #expect(plan == SigningKeyNamePlan(relabel: true, renamedEntries: [0, 1, 2]))
        #expect(plan.changesAccess)
    }

    @Test("the partition list and integrity digest are never renamed")
    func dataEntries() {
        let plan = SigningKeyNamePlan.plan(name: name, label: name, entries: [partition, integrity])

        #expect(plan.isUnchanged)
    }

    @Test("a label alone is relabelled without rewriting access")
    func labelOnly() {
        let plan = SigningKeyNamePlan.plan(
            name: name,
            label: "Imported Private Key",
            entries: entries(named: name)
        )

        #expect(plan == SigningKeyNamePlan(relabel: true, renamedEntries: []))
        #expect(!plan.changesAccess)
    }

    @Test("a missing label is a difference")
    func missingLabel() {
        #expect(SigningKeyNamePlan.plan(name: name, label: nil, entries: []).relabel)
    }

    @Test("only the entries that differ are renamed")
    func partial() {
        var mixed = entries(named: name)
        mixed[1] = KeyAccessEntry(authorizations: mixed[1].authorizations, description: "stdin")

        let plan = SigningKeyNamePlan.plan(name: name, label: name, entries: mixed)

        #expect(plan == SigningKeyNamePlan(relabel: false, renamedEntries: [1]))
    }

    @Test("the report names what the owner sees today, without the data entries")
    func currentNames() {
        let names = SigningKeyNames(label: "Imported Private Key", entries: entries(named: "stdin"))

        #expect(names == SigningKeyNames(label: "Imported Private Key", entries: [entries(named: "stdin")[0]]))
        #expect(names.promptNames == ["stdin"])
        #expect(names.labelClause(past: false) == "is labelled \"Imported Private Key\" in Keychain Access")
        #expect(names.promptClause(past: false) == "macOS dialogs call it \"stdin\"")
    }

    @Test("a missing label and an empty dialog name are said in words")
    func missingNames() {
        let blank = KeyAccessEntry(authorizations: [kSecACLAuthorizationSign as String], description: "")
        let stdin = KeyAccessEntry(authorizations: [kSecACLAuthorizationEncrypt as String], description: "stdin")

        #expect(SigningKeyNames(label: nil, entries: []).labelClause(past: true) == "had no label in Keychain Access")
        #expect(SigningKeyNames(label: nil, entries: [blank])
            .promptClause(past: false) == "macOS dialogs give it no name")
        #expect(
            SigningKeyNames(label: nil, entries: [stdin, blank]).promptClause(past: true)
                == "macOS dialogs called it \"stdin\" or gave it no name"
        )
    }

    @Test("check tells a label-only difference from one that needs the owner's approval")
    func outcomes() throws {
        let check = try SigningKeysCommand.parse(["check", keychain, name, digest])
        let rename = try SigningKeysCommand.parse(["name", keychain, name, digest])
        let stdin = SigningKeyNames(label: "Imported Private Key", entries: entries(named: "stdin"))
        let labelOnly = SigningKeyNames(label: "Imported Private Key", entries: entries(named: name))
        let everything = SigningKeyNamePlan(relabel: true, renamedEntries: [0, 1, 2])
        let label = SigningKeyNamePlan(relabel: true, renamedEntries: [])

        let checked = SigningKeysTool.outcome(check, plan: everything, names: stdin)
        let relabelled = SigningKeysTool.outcome(check, plan: label, names: labelOnly)
        let renamed = SigningKeysTool.outcome(rename, plan: everything, names: stdin)

        #expect(checked == .misnamed(stdin))
        #expect(checked.exitCode == 3)
        #expect(relabelled == .labelDiffers(labelOnly))
        #expect(relabelled.exitCode == 4)
        #expect(renamed == .renamed(stdin))
        #expect(renamed.exitCode == 0)
        let unchanged = SigningKeyNamePlan(relabel: false, renamedEntries: [])
        #expect(SigningKeysTool.outcome(check, plan: unchanged, names: labelOnly) == .named)
    }

    @Test("every message is a plain sentence that says which name is which")
    func messages() {
        let stdin = SigningKeyNames(label: "Imported Private Key", entries: entries(named: "stdin"))
        let labelOnly = SigningKeyNames(label: "Imported Private Key", entries: entries(named: name))

        #expect(
            SigningKeysTool.message(.named, name: name)
                == "The private key of the \"Remap Release Installer\" identity already shows that name "
                + "in Keychain Access and in macOS dialogs.\n"
        )
        #expect(
            SigningKeysTool.message(.misnamed(stdin), name: name)
                == "The private key of the \"Remap Release Installer\" identity is labelled "
                + "\"Imported Private Key\" in Keychain Access, and macOS dialogs call it \"stdin\".\n"
        )
        #expect(
            SigningKeysTool.message(.labelDiffers(labelOnly), name: name)
                == "The private key of the \"Remap Release Installer\" identity is labelled "
                + "\"Imported Private Key\" in Keychain Access; macOS dialogs already call it "
                + "\"Remap Release Installer\".\n"
        )
        #expect(
            SigningKeysTool.message(.renamed(stdin), name: name)
                == "Renamed the private key of the \"Remap Release Installer\" identity. It was labelled "
                + "\"Imported Private Key\" in Keychain Access, and macOS dialogs called it \"stdin\". "
                + "Both now show \"Remap Release Installer\".\n"
        )
    }
}

private let keychain = "/Users/example/Library/Keychains/login.keychain-db"
private let digest = String(repeating: "A", count: 64)

@Suite("Signing keys command")
struct SigningKeysCommandTests {
    @Test("parses both actions with a SHA-256 digest")
    func parses() throws {
        let command = try SigningKeysCommand.parse(["name", keychain, name, digest])

        #expect(command.action == .name)
        #expect(command.identityName == name)
        #expect(try SigningKeysCommand.parse(["check", keychain, name, digest]).action == .check)
    }

    @Test("refuses anything that is not a Remap identity before touching the keychain")
    func refuses() {
        let invalid: [[String]] = [
            [],
            ["rename", keychain, name, digest],
            ["name", "login.keychain-db", name, digest],
            ["name", "/tmp/../login.keychain-db", name, digest],
            ["name", keychain, "Imported Private Key", digest],
            ["name", keychain, "Remap \"quoted\"", digest],
            ["name", keychain, "Remap " + String(repeating: "x", count: 64), digest],
            ["name", keychain, name, String(repeating: "a", count: 64)],
            ["name", keychain, name, String(repeating: "A", count: 63)],
            ["name", keychain, name, String(repeating: "A", count: 40)],
            ["name", keychain, name, digest, "extra"]
        ]
        for arguments in invalid {
            #expect(throws: SigningKeysError.self) {
                try SigningKeysCommand.parse(arguments)
            }
        }
    }
}
