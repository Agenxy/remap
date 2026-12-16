# ADR-0043: Every Remap signing key is named after its identity

- Status: Accepted
- Date: 2026-12-15
- Deciders: Remap owner, Remap lead

## Context

During `make package-macos` macOS showed the owner this dialog:

> Remap Release Signer wants to sign using key "stdin" in your keychain.

The owner cannot judge a request about a key called "stdin". The standing rule
is that no prompt, keychain item, setting or log carries a default or filler
name.

macOS names a private key in two places. Keychain Access lists it by its label.
Every "wants to use key …" dialog names it by the description in the access
control list entry that is asking. `security import` sets both from where it
read the archive. A PKCS#12 archive piped through standard input gave the key
the prompt name "stdin". With `-f pkcs12`, the label was "Imported Private Key".
`import_identity_archive` in `tools/remap_macos_signing.py` already fixes this
for new imports by writing `<name>.p12` and importing that file.

Keys imported before that fix keep their old names. On the owner's Mac, three
login-keychain keys are labelled "Imported Private Key" and named "stdin" in
dialogs. Their certificates are "Remap Release Installer", "Remap Local
Installer" and "Remap Local Codesign". These keys cannot be recreated. The
Remap Release Installer certificate is pinned at
`docs/release/remap-release-installer.pem`, so its key must be kept. That
leaves renaming in place.

Renaming means rewriting the key's access control list, which is a trust
operation on the owner's keychain. macOS asks the owner to approve that change
with the login keychain password.

## Decision

### A compiled helper renames the key, only when a name differs

A new Swift executable, `remap-signing-keys` (`RemapSigningKeys`), takes a
keychain, an identity name and the SHA-256 of the identity's certificate. It
accepts no SHA-1: every caller already holds the SHA-256. Following ADR-0034 it embeds an Info.plist, with identifier
`org.agenxy.Remap.signing-keys` and the name "Remap Signing Keys", so that is
what its one dialog names.

- `check` reads the key's label and every access control list entry's prompt
  name. It exits 0 when all of them are the identity's name, 4 when only the
  label differs, and 3 when a prompt name differs. It writes nothing, and
  reading raises no dialog (measured on a scratch keychain). Its report says
  which name is which: the label in Keychain Access, and the name macOS
  dialogs show.
- `name` does what `check` does, then renames only what differs. It calls
  `SecKeychainItemSetAccess` only when an entry's name differs, because that
  call is what macOS asks the owner about. The label is changed with
  `SecItemUpdate`, which raises no dialog (measured on a scratch keychain; the
  relabelled key then signed with `codesign` and no prompt).

Two kinds of entry hold data in the description field, not a name: the partition
list (`ACLAuthorizationPartitionID`, a hex-encoded property list) and the
integrity digest (`ACLAuthorizationIntegrity`). They are never compared and
never rewritten. Each renamed entry keeps its trusted applications and prompt
selector exactly as read.

The helper renames a key only after it finds exactly one identity in that
keychain whose certificate has the given digest. It compares every identity in
the keychain by digest, however many there are, so a full keychain cannot make
the check fail. The certificate's subject
summary must equal the given name, and the name must be a short printable
"Remap …" name. The decision logic, `SigningKeyNamePlan`, is a pure function
with unit tests and needs no keychain.

The access control list API (`SecKeychainItemCopyAccess`,
`SecAccessCopyACLList`, `SecACLCopyContents`, `SecACLSetContents`,
`SecACLCopyAuthorizations`, `SecKeychainItemSetAccess`) is deprecated in the
SDK and has no replacement for file keychains. Each function is bound by its
exported symbol with `@_silgen_name`, as the release XAR signer and the
local identity cleanup already bind `SecKeychainOpen`. That keeps
warnings-as-errors intact without suppressing anything.

### The build repairs each identity as it resolves it

`tools/remap_macos_key_names.py` builds the helper with SwiftPM and runs it
once per process. Each identity resolver calls it right after it resolves an
identity:

- `ensure_local_codesigning_identity` (Remap Build Signing)
- `ensure_local_installer_identity` (Remap Local Installer)
- `ensure_release_installer_identity` (Remap Release Installer), after the
  identity is proven to match its pinned certificate

The tool runs `check` first. A key that is already named costs one read and no
prompt. A key whose label alone differs is relabelled at once and silently,
headless or not, because relabelling raises no dialog. For a key whose prompt
name differs, the build prints what is wrong and what macOS is about to ask,
then runs `name`. Where nobody can answer a dialog (`REMAP_HEADLESS_TRUST=1`),
it never runs `name` for such a key; it says to run `make name-signing-keys`
in an interactive terminal on the Mac with `REMAP_HEADLESS_TRUST` unset. Keys
created there are imported from a named file, so they are already named.

### Naming never blocks signing

A key's name only changes what Keychain Access and macOS dialogs show. Signing
works the same whatever the key is called, so the build never fails because of
it. If the helper cannot be built, `check` cannot inspect the key, `check` does
not finish within 30 seconds, nobody is there to approve a rename, or the
owner does not approve one within two minutes, the build prints a warning that
says what happened and signs with the key as it is.

### `make name-signing-keys` selects each key by certificate, never by name

`make name-signing-keys` repairs every Remap identity's key in the login
keychain at once, including "Remap Local Codesign", which no build resolves any
more. A name proves nothing, since anyone can create an identity called
"Remap Release Installer", and renaming its key would make it look like
Remap's. So `tools/remap_macos_key_inventory.py` selects each key the way the
build selects its identity:

- "Remap Release Installer" only if its certificate is the one pinned at
  `docs/release/remap-release-installer.pem`, compared by digest. The helper is
  given the pinned certificate's SHA-256, never the digest of whatever
  identity carries the name.
- "Remap Build Signing" and "Remap Local Installer" only if their own
  resolvers (`resolve_identity` in `tools/remap_macos_signing.py` and
  `tools/remap_macos_installer_signing.py`) accept them. "Remap Local
  Codesign" uses the code-signing resolver under its former name. An identity
  macOS does not consider usable is reported and left alone.
- A name that more than one identity in the keychain carries, valid or not, is
  refused, and none of those keys is renamed.

The task names every key it can select, then fails with a message for each one
it refused or could not rename. Unlike the build, its whole purpose is the
names, so it reports failure.

## Consequences

- The owner sees one dialog per misnamed key, once. It names the key by its
  old name ("stdin") for the last time. After that every dialog names the
  identity, and later builds change nothing.
- The pinned release key and its certificate are unchanged. Only the label and
  the prompt names change.
- A build never fails because of a key's name. The cost is that a misnamed key
  can survive a headless build; the warning says how to fix it.
- The helper is a build tool. No package carries it, so it is not in
  `PRODUCT_IDENTIFIERS`, and the product identity test holds it to its
  identifier separately.

**Needs measurement on a real Mac** the first time the owner runs the repair:
whether the dialog names "Remap Signing Keys", and whether `Remap Release
Signer` then shows the identity's name when it signs.
