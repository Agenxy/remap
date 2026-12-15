# SPDX-License-Identifier: GPL-3.0-or-later
"""Name every Remap signing key after its identity (ADR-0043).

macOS names a private key in two places: Keychain Access lists it by its label, and
every "wants to use key ..." dialog names it by its access control list. Keys imported
before `import_identity_archive` wrote a named file were called "stdin" in the dialog
and "Imported Private Key" in Keychain Access. Each time the build resolves a Remap
identity it calls `name_key_after_identity`, which asks `remap-signing-keys` whether
the key is named after the identity and, only when it is not, renames it. A key that
is already right is never written, so macOS asks the owner nothing.
"""

from __future__ import annotations

import functools
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

ROOT = Path(__file__).resolve().parent.parent
HELPER_PRODUCT = "remap-signing-keys"
HELPER_IDENTIFIER = "org.agenxy.Remap.signing-keys"
# `remap-signing-keys check` exits with this when the key is not named after its
# identity, and 0 when it is.
MISNAMED = 3
RENAME_TIMEOUT_SECONDS = 120
# Every identity Remap has ever created in a login keychain. "Remap Local Codesign" is
# what the local code-signing identity was called before it became "Remap Build
# Signing"; its key can still be in an owner's login keychain.
REMAP_IDENTITY_NAMES = (
    "Remap Build Signing",
    "Remap Local Codesign",
    "Remap Local Installer",
    "Remap Release Installer",
)
FIND_IDENTITY_PATTERN = re.compile(
    r'^\s*\d+\)\s+([0-9A-F]{40})\s+"([^"]+)"(?:\s+\([^)]*\))?\s*$'
)

Runner = Callable[[tuple[str, ...]], subprocess.CompletedProcess[str]]


class ResolvedIdentity(Protocol):
    """What every resolved Remap identity records: its name, certificate, keychain."""

    @property
    def name(self) -> str: ...

    @property
    def sha256(self) -> str: ...

    @property
    def keychain(self) -> Path: ...


def name_identity_key(
    identity: ResolvedIdentity,
    *,
    headless: bool,
    run: Runner | None = None,
    helper: Callable[[], Path] | None = None,
) -> bool:
    """Name the private key of an identity the build just resolved after it."""
    return name_key_after_identity(
        name=identity.name,
        certificate_digest=identity.sha256,
        keychain=identity.keychain,
        headless=headless,
        run=run,
        helper=helper,
    )


def name_key_after_identity(
    *,
    name: str,
    certificate_digest: str,
    keychain: Path,
    headless: bool,
    run: Runner | None = None,
    helper: Callable[[], Path] | None = None,
) -> bool:
    """Make sure the private key of `name` is named `name`. Returns whether it renamed.

    `certificate_digest` is the SHA-1 or SHA-256 of the identity's certificate, so the
    key renamed is exactly the one the caller resolved. Where nobody can answer the
    dialog that confirms the change (`headless`), a misnamed key is reported, not
    renamed; keys created there are imported from a named file and are already right.
    """
    runner = run or _run
    tool = str((helper or build_helper)())
    arguments = (str(keychain), name, certificate_digest)
    checked = runner((tool, "check", *arguments))
    if checked.returncode == 0:
        return False
    if checked.returncode != MISNAMED:
        raise RuntimeError(
            f"{HELPER_PRODUCT} could not inspect {name!r}: {_detail(checked)}"
        )
    if headless:
        raise RuntimeError(
            f"{checked.stdout.strip()} Nobody is here to approve renaming it; run "
            + "`make name-signing-keys` at this Mac."
        )
    print(rename_notice(name, checked.stdout.strip()), file=sys.stderr, flush=True)
    try:
        renamed = runner((tool, "name", *arguments))
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f'macOS asked to rename the key of "{name}", and the dialog was not answered '
            + "within two minutes. Run the same command again at this Mac and approve it."
        ) from None
    if renamed.returncode != 0:
        raise RuntimeError(
            f"{HELPER_PRODUCT} could not rename {name!r}: {_detail(renamed)}"
        )
    print(renamed.stdout.strip(), file=sys.stderr, flush=True)
    return True


def rename_notice(name: str, finding: str) -> str:
    """The lines printed just before macOS asks the owner to approve the rename."""
    return (
        f"{finding}\nmacOS will now ask for your login keychain password so that "
        + f'"Remap Signing Keys" can name this key "{name}" in every later dialog. '
        + "This is asked once; afterwards the key is left alone."
    )


def name_all_keys(
    keychain: Path,
    *,
    headless: bool,
    run: Runner | None = None,
    helper: Callable[[], Path] | None = None,
) -> list[str]:
    """Name every Remap identity's key in `keychain`. Returns the names renamed."""
    runner = run or _run
    listed = runner(("/usr/bin/security", "find-identity", str(keychain)))
    if listed.returncode != 0:
        raise RuntimeError(
            f"macOS could not list the keychain's identities: {_detail(listed)}"
        )
    identities = sorted(
        {
            (identity_name, fingerprint)
            for line in listed.stdout.splitlines()
            if (match := FIND_IDENTITY_PATTERN.fullmatch(line)) is not None
            for fingerprint, identity_name in [match.groups()]
            if identity_name in REMAP_IDENTITY_NAMES
        }
    )
    return [
        identity_name
        for identity_name, fingerprint in identities
        if name_key_after_identity(
            name=identity_name,
            certificate_digest=fingerprint,
            keychain=keychain,
            headless=headless,
            run=runner,
            helper=helper,
        )
    ]


@functools.cache
def build_helper() -> Path:
    """Build `remap-signing-keys` once per process and return its path.

    Its embedded Info.plist names it "Remap Signing Keys" and binds the identifier
    `HELPER_IDENTIFIER` in the linker's signature (ADR-0034), so that is the name the
    one dialog it can raise shows.
    """
    base = (
        "xcrun",
        "swift",
        "build",
        "--configuration",
        "release",
        "--package-path",
        "platforms/macos",
    )
    built = _run((*base, "--product", HELPER_PRODUCT))
    if built.returncode != 0:
        raise RuntimeError(f"could not build {HELPER_PRODUCT}: {_detail(built)}")
    located = _run((*base, "--show-bin-path"))
    if located.returncode != 0:
        raise RuntimeError(f"could not locate {HELPER_PRODUCT}: {_detail(located)}")
    tool = Path(located.stdout.strip()) / HELPER_PRODUCT
    if not tool.is_absolute() or not tool.is_file() or tool.is_symlink():
        raise RuntimeError(f"{HELPER_PRODUCT} was not built where SwiftPM said")
    return tool


def _detail(result: subprocess.CompletedProcess[str]) -> str:
    return (result.stderr or result.stdout or "no diagnostic").strip()


def _run(arguments: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        arguments,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=RENAME_TIMEOUT_SECONDS if arguments[0] != "xcrun" else 1_800,
    )
