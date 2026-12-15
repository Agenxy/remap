# SPDX-License-Identifier: GPL-3.0-or-later
"""Every Remap signing key is named after its identity, and only renamed when it is not."""

from __future__ import annotations

import contextlib
import io
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from tools import remap_macos_installer_signing as installer_signing
from tools import remap_macos_key_names as key_names
from tools import remap_macos_signing as codesigning
from tools import remap_tasks
from tools.remap_macos_installer_signing import LocalInstallerSigningIdentity

KEYCHAIN = Path("/Users/example/Library/Keychains/login.keychain-db")
TOOL = Path("/private/build/release/remap-signing-keys")
SHA256 = "A" * 64
NAMED = 'The key of "Remap Local Installer" is named after it.\n'
MISNAMED = (
    'The key of "Remap Local Installer" is named "Imported Private Key", "stdin", '
    + "not after its identity.\n"
)
RENAMED = (
    'Named the key of "Remap Local Installer" after it; it was named '
    + '"Imported Private Key", "stdin".\n'
)


class Recorder:
    """An injected runner that answers each command from a script, in order."""

    def __init__(self, *answers: tuple[int, str] | BaseException) -> None:
        self.answers: list[tuple[int, str] | BaseException] = list(answers)
        self.commands: list[tuple[str, ...]] = []

    def __call__(self, arguments: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        self.commands.append(arguments)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        code, output = answer
        return subprocess.CompletedProcess(arguments, code, output, "")


def _helper() -> Path:
    return TOOL


def _name(run: Recorder, *, headless: bool = False) -> tuple[bool, str]:
    errors = io.StringIO()
    with contextlib.redirect_stderr(errors):
        renamed = key_names.name_key_after_identity(
            name="Remap Local Installer",
            certificate_digest=SHA256,
            keychain=KEYCHAIN,
            headless=headless,
            run=run,
            helper=_helper,
        )
    return renamed, errors.getvalue()


def _command(action: str) -> tuple[str, ...]:
    return (str(TOOL), action, str(KEYCHAIN), "Remap Local Installer", SHA256)


class NameKeyAfterIdentityTests(unittest.TestCase):
    def test_a_key_already_named_is_only_checked(self) -> None:
        run = Recorder((0, NAMED))

        renamed, errors = _name(run)

        self.assertFalse(renamed)
        self.assertEqual(run.commands, [_command("check")])
        self.assertEqual(errors, "")

    def test_a_misnamed_key_is_renamed_after_the_owner_is_told(self) -> None:
        run = Recorder((3, MISNAMED), (0, RENAMED))

        renamed, errors = _name(run)

        self.assertTrue(renamed)
        self.assertEqual(run.commands, [_command("check"), _command("name")])
        self.assertIn('"stdin"', errors)
        self.assertIn("login keychain password", errors)
        self.assertIn('"Remap Signing Keys"', errors)
        self.assertTrue(errors.rstrip().endswith(RENAMED.strip()))

    def test_headless_reports_a_misnamed_key_instead_of_waiting_on_a_dialog(
        self,
    ) -> None:
        run = Recorder((3, MISNAMED))

        with self.assertRaisesRegex(RuntimeError, "make name-signing-keys"):
            _ = _name(run, headless=True)
        self.assertEqual(run.commands, [_command("check")])

    def test_an_inspection_failure_is_never_taken_for_a_misnamed_key(self) -> None:
        run = Recorder((2, "remap-signing-keys: expected exactly one identity"))

        with self.assertRaisesRegex(RuntimeError, "could not inspect"):
            _ = _name(run)
        self.assertEqual(run.commands, [_command("check")])

    def test_an_unanswered_dialog_says_how_to_resume(self) -> None:
        run = Recorder(
            (3, MISNAMED), subprocess.TimeoutExpired("remap-signing-keys", 120)
        )

        with self.assertRaisesRegex(RuntimeError, "not answered within two minutes"):
            _ = _name(run)

    def test_a_refused_rename_fails_the_build(self) -> None:
        run = Recorder(
            (3, MISNAMED), (2, "macOS could not change the key's prompt name")
        )

        with self.assertRaisesRegex(RuntimeError, "could not rename"):
            _ = _name(run)

    def test_a_resolved_identity_is_named_by_its_certificate(self) -> None:
        identity = LocalInstallerSigningIdentity(
            name="Remap Local Installer",
            sha1="B" * 40,
            sha256=SHA256,
            keychain=KEYCHAIN,
        )
        run = Recorder((0, NAMED))

        self.assertFalse(
            key_names.name_identity_key(
                identity, headless=False, run=run, helper=_helper
            )
        )
        self.assertEqual(run.commands, [_command("check")])


class IdentityResolutionTests(unittest.TestCase):
    def test_the_local_installer_identity_names_its_key_once_resolved(self) -> None:
        identity = LocalInstallerSigningIdentity(
            name="Remap Local Installer",
            sha1="B" * 40,
            sha256=SHA256,
            keychain=KEYCHAIN,
        )
        with (
            mock.patch.object(
                installer_signing,
                "_ensure_local_installer_identity",
                return_value=identity,
            ),
            mock.patch.object(key_names, "name_identity_key") as name,
        ):
            resolved = installer_signing.ensure_local_installer_identity()

        self.assertEqual(resolved, identity)
        name.assert_called_once_with(identity, headless=codesigning.headless_trust())

    def test_the_task_names_every_key_in_the_login_keychain(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(remap_tasks, "require_macos"),
            mock.patch.object(remap_tasks, "login_keychain", return_value=KEYCHAIN),
            mock.patch.object(
                remap_tasks, "name_all_keys", return_value=["Remap Release Installer"]
            ) as name_all,
            contextlib.redirect_stdout(output),
        ):
            remap_tasks.TASKS["name-signing-keys"]()

        name_all.assert_called_once_with(KEYCHAIN, headless=mock.ANY)
        self.assertIn("Remap Release Installer", output.getvalue())


class NameAllKeysTests(unittest.TestCase):
    def test_every_remap_identity_in_the_keychain_and_nothing_else(self) -> None:
        listing = (
            "Policy: X.509 Basic\n"
            "  Matching identities\n"
            f'  1) {"1" * 40} "Remap Release Installer"\n'
            f'  2) {"2" * 40} "Remap Local Codesign" (CSSMERR_TP_NOT_TRUSTED)\n'
            f'  3) {"3" * 40} "Someone Else"\n'
            "     3 identities found\n"
            "  Valid identities only\n"
            f'  1) {"1" * 40} "Remap Release Installer"\n'
            "     1 valid identities found\n"
        )
        run = Recorder((0, listing), (3, "misnamed"), (0, "renamed"), (0, "named"))

        with contextlib.redirect_stderr(io.StringIO()):
            renamed = key_names.name_all_keys(
                KEYCHAIN, headless=False, run=run, helper=_helper
            )

        self.assertEqual(renamed, ["Remap Local Codesign"])
        self.assertEqual(
            run.commands,
            [
                ("/usr/bin/security", "find-identity", str(KEYCHAIN)),
                (str(TOOL), "check", str(KEYCHAIN), "Remap Local Codesign", "2" * 40),
                (str(TOOL), "name", str(KEYCHAIN), "Remap Local Codesign", "2" * 40),
                (
                    str(TOOL),
                    "check",
                    str(KEYCHAIN),
                    "Remap Release Installer",
                    "1" * 40,
                ),
            ],
        )


class BuildHelperTests(unittest.TestCase):
    def test_builds_only_the_helper_product_and_finds_it_where_swiftpm_says(
        self,
    ) -> None:
        key_names.build_helper.cache_clear()
        self.addCleanup(key_names.build_helper.cache_clear)
        run = Recorder((0, ""), (0, f"{TOOL.parent}\n"))
        with (
            mock.patch.object(key_names, "_run", run),
            mock.patch.object(Path, "is_file", return_value=True),
            mock.patch.object(Path, "is_symlink", return_value=False),
        ):
            self.assertEqual(key_names.build_helper(), TOOL)

        self.assertIn("--product", run.commands[0])
        self.assertIn("remap-signing-keys", run.commands[0])
        self.assertIn("--show-bin-path", run.commands[1])

    def test_a_failed_build_says_so(self) -> None:
        key_names.build_helper.cache_clear()
        self.addCleanup(key_names.build_helper.cache_clear)
        run = Recorder((1, "error: compile failed"))
        with (
            mock.patch.object(key_names, "_run", run),
            self.assertRaisesRegex(RuntimeError, "could not build remap-signing-keys"),
        ):
            _ = key_names.build_helper()


if __name__ == "__main__":
    _ = unittest.main()
