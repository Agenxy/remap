// SPDX-License-Identifier: GPL-3.0-or-later
import CryptoKit
import Foundation
import Security

/// The private key of one Remap identity in one file keychain, and its two names.
///
/// Access control lists exist only in file keychains, and Security exposes them only
/// through API it marks deprecated with no replacement. As `MacOSLocalCodeSigningIdentityCleanup`
/// and the release XAR signer already do for `SecKeychainOpen`, each function is bound by
/// its exported symbol, which keeps its public C signature without silencing every
/// deprecation warning in the target.
struct KeychainSigningKey {
    let key: SecKey
    let keychain: SecKeychain
    let label: String?
    let access: SecAccess
    let entries: [SecACL]
    let names: [KeyAccessEntry]

    private static let maximumIdentities = 64

    static func open(_ command: SigningKeysCommand) throws -> Self {
        let keychain = try openKeychain(command.keychainPath)
        let identity = try identity(in: keychain, command: command)
        var key: SecKey?
        let keyStatus = SecIdentityCopyPrivateKey(identity, &key)
        guard keyStatus == errSecSuccess, let key else {
            throw SigningKeysError.keychain("find the identity's private key", keyStatus)
        }
        var access: SecAccess?
        let accessStatus = remapSigningKeysCopyAccess(item(key), &access)
        guard accessStatus == errSecSuccess, let access else {
            throw SigningKeysError.keychain("read the key's access control list", accessStatus)
        }
        var list: CFArray?
        let listStatus = remapSigningKeysCopyACLList(access, &list)
        guard listStatus == errSecSuccess, let entries = list as? [SecACL] else {
            throw SigningKeysError.keychain("read the key's access control list", listStatus)
        }
        return try Self(
            key: key,
            keychain: keychain,
            label: label(of: key, in: keychain),
            access: access,
            entries: entries,
            names: entries.map(accessEntry)
        )
    }

    func plan(for name: String) -> SigningKeyNamePlan {
        SigningKeyNamePlan.plan(name: name, label: label, entries: names)
    }

    /// Rename exactly what `plan` says differs. The access control list is written once,
    /// and only when an entry differs, because macOS asks the owner to approve that write.
    func apply(_ plan: SigningKeyNamePlan, name: String) throws {
        if plan.changesAccess {
            for index in plan.renamedEntries {
                try Self.rename(entries[index], to: name)
            }
            let status = remapSigningKeysSetAccess(Self.item(key), access)
            guard status == errSecSuccess else {
                throw SigningKeysError.keychain("change the key's prompt name", status)
            }
        }
        if plan.relabel {
            let query: [CFString: Any] = [
                kSecClass: kSecClassKey,
                kSecValueRef: key,
                kSecMatchSearchList: [keychain],
                kSecUseDataProtectionKeychain: false
            ]
            let status = SecItemUpdate(
                query as CFDictionary,
                [kSecAttrLabel: name] as CFDictionary
            )
            guard status == errSecSuccess else {
                throw SigningKeysError.keychain("change the key's label", status)
            }
        }
    }

    private static func rename(_ entry: SecACL, to name: String) throws {
        var applications: CFArray?
        var description: CFString?
        var prompt: UInt16 = 0
        let readStatus = remapSigningKeysCopyContents(entry, &applications, &description, &prompt)
        guard readStatus == errSecSuccess else {
            throw SigningKeysError.keychain("read an access control entry", readStatus)
        }
        // The trusted applications and the prompt behaviour are written back exactly as
        // read: only the name changes.
        let status = remapSigningKeysSetContents(entry, applications, name as CFString, prompt)
        guard status == errSecSuccess else {
            throw SigningKeysError.keychain("rename an access control entry", status)
        }
    }

    private static func accessEntry(_ entry: SecACL) throws -> KeyAccessEntry {
        var applications: CFArray?
        var description: CFString?
        var prompt: UInt16 = 0
        let status = remapSigningKeysCopyContents(entry, &applications, &description, &prompt)
        guard status == errSecSuccess else {
            throw SigningKeysError.keychain("read an access control entry", status)
        }
        let authorizations = remapSigningKeysCopyAuthorizations(entry) as? [String] ?? []
        return KeyAccessEntry(
            authorizations: authorizations,
            description: (description as String?) ?? ""
        )
    }

    private static func label(of key: SecKey, in keychain: SecKeychain) throws -> String? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassKey,
            kSecValueRef: key,
            kSecMatchSearchList: [keychain],
            kSecReturnAttributes: true,
            kSecUseDataProtectionKeychain: false
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let attributes = result as? [CFString: Any] else {
            throw SigningKeysError.keychain("read the key's label", status)
        }
        return attributes[kSecAttrLabel] as? String
    }

    private static func openKeychain(_ path: String) throws -> SecKeychain {
        var keychain: SecKeychain?
        let status = path.withCString { remapSigningKeysKeychainOpen($0, &keychain) }
        guard status == errSecSuccess, let keychain else {
            throw SigningKeysError.keychain("open the keychain", status)
        }
        return keychain
    }

    /// The one identity in `keychain` whose certificate has the given digest and is named
    /// as the caller says. A key is never renamed after a name its certificate does not
    /// carry.
    private static func identity(
        in keychain: SecKeychain,
        command: SigningKeysCommand
    ) throws -> SecIdentity {
        let query: [CFString: Any] = [
            kSecClass: kSecClassIdentity,
            kSecMatchLimit: kSecMatchLimitAll,
            kSecMatchSearchList: [keychain],
            kSecReturnRef: true,
            kSecUseDataProtectionKeychain: false
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SigningKeysError.keychain("list the keychain's identities", status)
        }
        let identities = (result as? [SecIdentity]) ?? []
        guard identities.count <= maximumIdentities else {
            throw SigningKeysError.identity("the keychain holds more identities than Remap will inspect")
        }
        let matching = try identities.filter { identity in
            try digest(of: certificate(identity), length: command.certificateDigest.utf8.count)
                == command.certificateDigest
        }
        guard matching.count == 1 else {
            throw SigningKeysError.identity(
                "expected exactly one identity whose certificate is \(command.certificateDigest), "
                    + "found \(matching.count)"
            )
        }
        let summary = try SecCertificateCopySubjectSummary(certificate(matching[0])) as String?
        guard summary == command.identityName else {
            throw SigningKeysError.identity(
                "that certificate is named \(summary ?? "nothing"), not \(command.identityName)"
            )
        }
        return matching[0]
    }

    private static func certificate(_ identity: SecIdentity) throws -> SecCertificate {
        var certificate: SecCertificate?
        let status = SecIdentityCopyCertificate(identity, &certificate)
        guard status == errSecSuccess, let certificate else {
            throw SigningKeysError.keychain("read an identity's certificate", status)
        }
        return certificate
    }

    private static func digest(of certificate: SecCertificate, length: Int) -> String {
        let data = SecCertificateCopyData(certificate) as Data
        let bytes: [UInt8] = length == 40
            ? Array(Insecure.SHA1.hash(data: data))
            : Array(SHA256.hash(data: data))
        return bytes.map { String(format: "%02X", $0) }.joined()
    }

    /// A file-keychain key is a keychain item; the Security API takes it as one.
    private static func item(_ key: SecKey) -> SecKeychainItem {
        unsafeBitCast(key, to: SecKeychainItem.self)
    }
}

@_silgen_name("SecKeychainOpen")
private func remapSigningKeysKeychainOpen(
    _ pathName: UnsafePointer<CChar>,
    _ keychain: UnsafeMutablePointer<SecKeychain?>
) -> OSStatus

@_silgen_name("SecKeychainItemCopyAccess")
private func remapSigningKeysCopyAccess(
    _ item: SecKeychainItem,
    _ access: UnsafeMutablePointer<SecAccess?>
) -> OSStatus

@_silgen_name("SecKeychainItemSetAccess")
private func remapSigningKeysSetAccess(_ item: SecKeychainItem, _ access: SecAccess) -> OSStatus

@_silgen_name("SecAccessCopyACLList")
private func remapSigningKeysCopyACLList(
    _ access: SecAccess,
    _ list: UnsafeMutablePointer<CFArray?>
) -> OSStatus

@_silgen_name("SecACLCopyContents")
private func remapSigningKeysCopyContents(
    _ entry: SecACL,
    _ applications: UnsafeMutablePointer<CFArray?>,
    _ description: UnsafeMutablePointer<CFString?>,
    _ prompt: UnsafeMutablePointer<UInt16>
) -> OSStatus

@_silgen_name("SecACLSetContents")
private func remapSigningKeysSetContents(
    _ entry: SecACL,
    _ applications: CFArray?,
    _ description: CFString,
    _ prompt: UInt16
) -> OSStatus

@_silgen_name("SecACLCopyAuthorizations")
private func remapSigningKeysCopyAuthorizations(_ entry: SecACL) -> CFArray?
