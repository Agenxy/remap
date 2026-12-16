// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

enum SigningKeysError: Error, Equatable, LocalizedError {
    case usage(String)
    case identity(String)
    case keychain(String, OSStatus)

    var errorDescription: String? {
        switch self {
        case let .usage(message):
            message + "\n" + SigningKeysCommand.usage
        case let .identity(message):
            message
        case let .keychain(action, status):
            "macOS could not \(action) (OSStatus \(status))"
        }
    }
}

/// `check` reports whether a key is named after its identity and changes nothing.
/// `name` makes it so, and is a no-op when it already is.
struct SigningKeysCommand: Equatable {
    enum Action: String {
        case check
        case name
    }

    let action: Action
    let keychainPath: String
    let identityName: String
    let certificateDigest: String

    static let usage = """
    usage: remap-signing-keys check <keychain> <identity name> <certificate digest>
           remap-signing-keys name <keychain> <identity name> <certificate digest>

    The digest is the SHA-256 of the identity's certificate, in uppercase hex.
    check exits 0 when the key is named after the identity, 4 when only its Keychain
    Access label differs, and 3 when a name macOS dialogs show differs. Renaming a label
    raises no dialog; renaming what dialogs show asks the owner to approve it.
    """
    static let maximumNameLength = 64

    static func parse(_ arguments: [String]) throws -> Self {
        guard arguments.count == 4 else {
            throw SigningKeysError.usage("expected an action and three arguments")
        }
        guard let action = Action(rawValue: arguments[0]) else {
            throw SigningKeysError.usage("unknown action \(arguments[0])")
        }
        guard isCanonicalKeychainPath(arguments[1]) else {
            throw SigningKeysError.usage("the keychain must be an absolute .keychain-db path")
        }
        guard isRemapIdentityName(arguments[2]) else {
            throw SigningKeysError.usage("the identity name must be a Remap identity's name")
        }
        guard isCanonicalDigest(arguments[3]) else {
            throw SigningKeysError.usage("the certificate digest must be a SHA-256 in 64 uppercase hex digits")
        }
        return Self(
            action: action,
            keychainPath: arguments[1],
            identityName: arguments[2],
            certificateDigest: arguments[3]
        )
    }

    static func isCanonicalDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { byte in
            (48 ... 57).contains(byte) || (65 ... 70).contains(byte)
        }
    }

    static func isCanonicalKeychainPath(_ value: String) -> Bool {
        value.hasPrefix("/")
            && URL(fileURLWithPath: value).standardizedFileURL.path == value
            && value.hasSuffix(".keychain-db")
    }

    /// A key is only ever named after a Remap identity: a short, printable name that says
    /// it is Remap's. Anything else is refused before the keychain is touched.
    static func isRemapIdentityName(_ value: String) -> Bool {
        value.hasPrefix("Remap ")
            && value.count <= maximumNameLength
            && value == value.trimmingCharacters(in: .whitespaces)
            && value.unicodeScalars.allSatisfy { scalar in
                scalar.isASCII && scalar.value >= 0x20 && scalar.value < 0x7F && scalar != "\""
            }
    }
}
