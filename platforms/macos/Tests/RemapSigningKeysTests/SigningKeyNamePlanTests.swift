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
        let names = SigningKeyNamePlan.currentNames(
            label: "Imported Private Key",
            entries: entries(named: "stdin")
        )

        #expect(names == ["Imported Private Key", "stdin"])
    }

    @Test("check reports a misnamed key, and name reports what it renamed")
    func outcomes() throws {
        let plan = SigningKeyNamePlan.plan(
            name: name,
            label: "Imported Private Key",
            entries: entries(named: "stdin")
        )
        let check = try SigningKeysCommand.parse(["check", keychain, name, digest])
        let rename = try SigningKeysCommand.parse(["name", keychain, name, digest])
        let current = "\"Imported Private Key\", \"stdin\""

        let checked = SigningKeysTool.outcome(
            check, plan: plan, names: entries(named: "stdin"), label: "Imported Private Key"
        )
        let renamed = SigningKeysTool.outcome(
            rename, plan: plan, names: entries(named: "stdin"), label: "Imported Private Key"
        )

        #expect(checked == .misnamed(current))
        #expect(checked.exitCode == 3)
        #expect(renamed == .renamed(current))
        #expect(renamed.exitCode == 0)
        #expect(
            SigningKeysTool.outcome(
                check,
                plan: SigningKeyNamePlan(relabel: false, renamedEntries: []),
                names: [],
                label: name
            ) == .named
        )
    }
}

private let keychain = "/Users/example/Library/Keychains/login.keychain-db"
private let digest = String(repeating: "A", count: 64)

@Suite("Signing keys command")
struct SigningKeysCommandTests {
    @Test("parses both actions with a SHA-1 or SHA-256 digest")
    func parses() throws {
        let command = try SigningKeysCommand.parse(["name", keychain, name, digest])
        let sha1 = String(repeating: "0", count: 40)

        #expect(command.action == .name)
        #expect(command.identityName == name)
        #expect(try SigningKeysCommand.parse(["check", keychain, name, sha1]).action == .check)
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
            ["name", keychain, name, digest, "extra"]
        ]
        for arguments in invalid {
            #expect(throws: SigningKeysError.self) {
                try SigningKeysCommand.parse(arguments)
            }
        }
    }
}
