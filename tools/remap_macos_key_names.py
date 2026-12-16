# SPDX-License-Identifier: GPL-3.0-or-later
"""Name every Remap signing key after its identity (ADR-0043).

macOS names a private key in two places: Keychain Access lists it by its label, and
every "wants to use key ..." dialog names it by its access control list. Keys imported
before `import_identity_archive` wrote a named file were called "stdin" in the dialog
and "Imported Private Key" in Keychain Access. Each time the build resolves a Remap
identity it calls `name_identity_key`, which asks `remap-signing-keys` whether the key
is named after the identity and, only when it is not, renames it. A key that is already
right is never written, so macOS asks the owner nothing. A key's name is cosmetic, so
naming never stops the build. `tools/remap_macos_key_inventory.py` chooses which keys
`make name-signing-keys` renames.
"""

from __future__ import annotations

import functools
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

ROOT = Path(__file__).resolve().parent.parent
HELPER_PRODUCT = "remap-signing-keys"
HELPER_IDENTIFIER = "org.agenxy.Remap.signing-keys"
# What `remap-signing-keys check` exits with: the key is named after its identity; a
# name macOS dialogs show differs, which only the owner can approve renaming; or only
# its Keychain Access label differs, which is renamed without any dialog.
NAMED = 0
MISNAMED = 3
LABEL_ONLY = 4
# `check` only reads, so it is given far less time than a rename the owner must approve.
CHECK_TIMEOUT_SECONDS = 30
RENAME_TIMEOUT_SECONDS = 120
BUILD_TIMEOUT_SECONDS = 1_800
HEADLESS_VARIABLE = "REMAP_HEADLESS_TRUST"

Runner = Callable[[tuple[str, ...], int], subprocess.CompletedProcess[str]]


class KeyNamingError(RuntimeError):
    """A key could not be checked or renamed. Signing never depends on its name."""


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
    """Name the private key of an identity the build just resolved after it.

    A key's name only changes what Keychain Access and macOS dialogs show, so nothing
    here can stop the build: a key that cannot be checked or renamed is reported as a
    warning and the build signs with it as it is.
    """
    try:
        return name_key_after_identity(
            name=identity.name,
            certificate_digest=identity.sha256,
            keychain=identity.keychain,
            headless=headless,
            run=run,
            helper=helper,
        )
    except KeyNamingError as error:
        print(naming_warning(error), file=sys.stderr, flush=True)
        return False


def naming_warning(error: KeyNamingError) -> str:
    """The warning printed when a key could not be named, before the build goes on."""
    return (
        f"Warning: {error}\nSigning continues. The key's name only changes what "
        + "Keychain Access and macOS dialogs show."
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

    `certificate_digest` is the SHA-256 of the identity's certificate, so the key
    renamed is exactly the one the caller resolved. A label alone is renamed without
    a dialog, even where nobody can answer one (`headless`); a name dialogs show is
    renamed only where the owner can approve it. Raises `KeyNamingError` otherwise.
    """
    runner = run or _run
    tool = str((helper or build_helper)())
    arguments = (str(keychain), name, certificate_digest)
    checked = _check(runner, (tool, "check", *arguments), name)
    if checked.returncode == NAMED:
        return False
    if checked.returncode == LABEL_ONLY:
        _ = _rename(runner, (tool, "name", *arguments), name)
        return True
    if checked.returncode != MISNAMED:
        raise KeyNamingError(
            f'{HELPER_PRODUCT} could not inspect the private key of "{name}": '
            + _detail(checked)
        )
    if headless:
        raise KeyNamingError(headless_notice(checked.stdout.strip()))
    print(rename_notice(name, checked.stdout.strip()), file=sys.stderr, flush=True)
    renamed = _rename(runner, (tool, "name", *arguments), name)
    print(renamed.stdout.strip(), file=sys.stderr, flush=True)
    return True


def headless_notice(finding: str) -> str:
    """Why a key was not renamed where nobody can approve it, and how to do it."""
    return (
        f"{finding} Renaming that needs your approval in a macOS dialog, which "
        + f"nobody can give while {HEADLESS_VARIABLE} is set. Run "
        + "`make name-signing-keys` in an interactive terminal on this Mac, with "
        + f"{HEADLESS_VARIABLE} unset, and approve the dialog."
    )


def rename_notice(name: str, finding: str) -> str:
    """The lines printed just before macOS asks the owner to approve the rename."""
    return (
        f"{finding}\nmacOS will now ask for your login keychain password so that "
        + f'"Remap Signing Keys" can name this key "{name}" in every later dialog. '
        + "This is asked once; afterwards the key is left alone."
    )


def _check(
    runner: Runner, command: tuple[str, ...], name: str
) -> subprocess.CompletedProcess[str]:
    try:
        return runner(command, CHECK_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise KeyNamingError(
            f'{HELPER_PRODUCT} did not finish checking the private key of "{name}" '
            + f"within {CHECK_TIMEOUT_SECONDS} seconds. If macOS asked to unlock the "
            + "keychain, that dialog was not answered."
        ) from None
    except OSError as error:
        raise KeyNamingError(
            f'{HELPER_PRODUCT} could not be started to check the key of "{name}": '
            + f"{error.strerror or error}"
        ) from None


def _rename(
    runner: Runner, command: tuple[str, ...], name: str
) -> subprocess.CompletedProcess[str]:
    try:
        renamed = runner(command, RENAME_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise KeyNamingError(
            f'macOS asked to rename the private key of "{name}", and the dialog was not '
            + "answered within two minutes. Run `make name-signing-keys` at this Mac "
            + "and approve it."
        ) from None
    except OSError as error:
        raise KeyNamingError(
            f'{HELPER_PRODUCT} could not be started to rename the key of "{name}": '
            + f"{error.strerror or error}"
        ) from None
    if renamed.returncode != 0:
        raise KeyNamingError(
            f'{HELPER_PRODUCT} could not rename the private key of "{name}": '
            + _detail(renamed)
        )
    return renamed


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
    _ = _build_step((*base, "--product", HELPER_PRODUCT), "build")
    located = _build_step((*base, "--show-bin-path"), "locate")
    tool = Path(located.stdout.strip()) / HELPER_PRODUCT
    if not tool.is_absolute() or not tool.is_file() or tool.is_symlink():
        raise KeyNamingError(f"{HELPER_PRODUCT} was not built where SwiftPM said")
    return tool


def _build_step(
    arguments: tuple[str, ...], purpose: str
) -> subprocess.CompletedProcess[str]:
    try:
        result = _run(arguments, BUILD_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise KeyNamingError(f"could not {purpose} {HELPER_PRODUCT}: {error}") from None
    if result.returncode != 0:
        raise KeyNamingError(f"could not {purpose} {HELPER_PRODUCT}: {_detail(result)}")
    return result


def _detail(result: subprocess.CompletedProcess[str]) -> str:
    return (result.stderr or result.stdout or "no diagnostic").strip()


def _run(arguments: tuple[str, ...], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        arguments,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
