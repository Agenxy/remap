# SPDX-License-Identifier: GPL-3.0-or-later
"""Which Remap signing keys `make name-signing-keys` renames, chosen by certificate.

A name proves nothing: anyone can create an identity called "Remap Release Installer".
Renaming such a key after its name would make it look like Remap's own. So each key is
chosen the way the build chooses its identity (ADR-0043). The release identity must be
the certificate pinned at `docs/release/remap-release-installer.pem`, and each local
identity must be one its resolver accepts. A name that more than one identity in the
keychain carries is refused, and none of those keys is renamed.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from tools import remap_macos_installer_signing as installer_signing
from tools import remap_macos_key_names as key_names
from tools import remap_macos_release_installer_signing as release_signing
from tools import remap_macos_signing as codesigning

ROOT = Path(__file__).resolve().parent.parent
# What the local code-signing identity was called before it became "Remap Build
# Signing". Its key can still be in an owner's login keychain, and no build resolves it
# any more, so only this task names it.
FORMER_CODESIGN_NAME = "Remap Local Codesign"
REMAP_IDENTITY_NAMES = (
    codesigning.IDENTITY_NAME,
    FORMER_CODESIGN_NAME,
    installer_signing.IDENTITY_NAME,
    release_signing.IDENTITY_NAME,
)
FIND_IDENTITY_PATTERN = re.compile(
    r'^\s*\d+\)\s+([0-9A-F]{40})\s+"([^"]+)"(?:\s+\([^)]*\))?\s*$'
)
LIST_TIMEOUT_SECONDS = 30

Lister = Callable[[Path], str]


class KeyRefusal(RuntimeError):
    """An identity whose key `make name-signing-keys` will not rename."""


@dataclass(frozen=True)
class SelectedKey:
    """A key to name: the identity's name and the SHA-256 of its certificate."""

    name: str
    sha256: str


@dataclass
class KeyNamingReport:
    """What `name_all_keys` did with every Remap identity it found."""

    renamed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)


def name_all_keys(
    keychain: Path,
    *,
    headless: bool,
    root: Path = ROOT,
    list_identities: Lister | None = None,
    run: key_names.Runner | None = None,
    helper: Callable[[], Path] | None = None,
) -> KeyNamingReport:
    """Name every Remap identity's key in `keychain` that is provably Remap's."""
    report = KeyNamingReport()
    listed = listed_identities((list_identities or _list_identities)(keychain))
    for name, fingerprints in sorted(listed.items()):
        try:
            selected = select_key(name, fingerprints, keychain, root=root)
            if selected is None:
                report.skipped.append(not_used_notice(name))
            elif key_names.name_key_after_identity(
                name=selected.name,
                certificate_digest=selected.sha256,
                keychain=keychain,
                headless=headless,
                run=run,
                helper=helper,
            ):
                report.renamed.append(selected.name)
        except RuntimeError as error:
            report.refused.append(str(error))
    return report


def listed_identities(listing: str) -> dict[str, set[str]]:
    """The SHA-1 of every identity with a Remap name in a `find-identity` listing.

    The listing has every identity, valid or not, so a second identity of one name is
    seen even when macOS does not consider it usable.
    """
    listed: dict[str, set[str]] = {}
    for line in listing.splitlines():
        match = FIND_IDENTITY_PATTERN.fullmatch(line)
        if match is not None and match.group(2) in REMAP_IDENTITY_NAMES:
            listed.setdefault(match.group(2), set()).add(match.group(1))
    return listed


def select_key(
    name: str, fingerprints: set[str], keychain: Path, *, root: Path
) -> SelectedKey | None:
    """The key of `name` to rename, `None` to leave it alone, or `KeyRefusal`."""
    if len(fingerprints) != 1:
        listed = ", ".join(sorted(fingerprints))
        raise KeyRefusal(
            f'{len(fingerprints)} identities in the keychain are named "{name}" '
            + f"({listed}), so it is not clear which key is Remap's. None of them was "
            + "renamed. Remove the ones that are not Remap's and run "
            + "`make name-signing-keys` again."
        )
    (sha1,) = fingerprints
    if name == release_signing.IDENTITY_NAME:
        return pinned_release_key(sha1, root)
    resolved = resolve_local_identity(name, keychain)
    if resolved is None:
        return None
    if resolved.sha1 != sha1:
        raise KeyRefusal(
            f'The identity named "{name}" changed while its key was being checked. '
            + "Its key was not renamed; run `make name-signing-keys` again."
        )
    return SelectedKey(name, resolved.sha256)


def pinned_release_key(sha1: str, root: Path) -> SelectedKey:
    """The release identity's key, only if its certificate is the pinned one."""
    pinned = root / release_signing.PINNED_CERTIFICATE
    pinned_sha1, pinned_sha256 = release_signing.certificate_digests(pinned)
    if sha1 != pinned_sha1:
        raise KeyRefusal(
            f'The identity named "{release_signing.IDENTITY_NAME}" in the keychain '
            + f"({sha1}) is not the certificate pinned at "
            + f"{release_signing.PINNED_CERTIFICATE}, so its key was not renamed."
        )
    return SelectedKey(release_signing.IDENTITY_NAME, pinned_sha256)


def resolve_local_identity(
    name: str, keychain: Path
) -> (
    codesigning.LocalCodeSigningIdentity
    | installer_signing.LocalInstallerSigningIdentity
    | None
):
    """Resolve a local identity exactly as the build resolves it."""
    if name == installer_signing.IDENTITY_NAME:
        return installer_signing.resolve_identity(keychain)
    return codesigning.resolve_identity(keychain, name)


def not_used_notice(name: str) -> str:
    """Why the key of an identity macOS does not consider usable was left alone."""
    return (
        f'"{name}" is in the keychain, but macOS does not consider it a usable signing '
        + "identity, so its key was left alone."
    )


def _list_identities(keychain: Path) -> str:
    try:
        listed = subprocess.run(
            ("/usr/bin/security", "find-identity", str(keychain)),
            check=False,
            capture_output=True,
            text=True,
            timeout=LIST_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"macOS did not list the keychain's identities within {LIST_TIMEOUT_SECONDS} "
            + "seconds."
        ) from None
    if listed.returncode != 0:
        detail = (listed.stderr or listed.stdout or "no diagnostic").strip()
        raise RuntimeError(f"macOS could not list the keychain's identities: {detail}")
    return listed.stdout
