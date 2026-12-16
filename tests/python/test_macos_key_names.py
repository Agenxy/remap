# SPDX-License-Identifier: GPL-3.0-or-later
"""Every Remap signing key is named after its identity, and only renamed when it is not."""

from __future__ import annotations

import contextlib
import io
import subprocess
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

from tools import remap_macos_installer_signing as installer_signing
from tools import remap_macos_key_inventory as inventory
from tools import remap_macos_key_names as key_names
from tools import remap_macos_release_installer_signing as release_signing
from tools import remap_macos_signing as codesigning
from tools import remap_tasks
from tools.remap_macos_installer_signing import LocalInstallerSigningIdentity
from tools.remap_macos_signing import LocalCodeSigningIdentity

KEYCHAIN = Path("/Users/example/Library/Keychains/login.keychain-db")
TOOL = Path("/private/build/release/remap-signing-keys")
SHA256 = "A" * 64
NAMED = (
    'The private key of the "Remap Local Installer" identity already shows that name '
    + "in Keychain Access and in macOS dialogs.\n"
)
MISNAMED = (
    'The private key of the "Remap Local Installer" identity is labelled "Imported '
    + 'Private Key" in Keychain Access, and macOS dialogs call it "stdin".\n'
)
LABEL_ONLY = (
    'The private key of the "Remap Local Installer" identity is labelled "Imported '
    + 'Private Key" in Keychain Access; macOS dialogs already call it "Remap Local '
    + 'Installer".\n'
)
RENAMED = (
    'Renamed the private key of the "Remap Local Installer" identity. It was labelled '
    + '"Imported Private Key" in Keychain Access, and macOS dialogs called it "stdin". '
    + 'Both now show "Remap Local Installer".\n'
)


class Recorder:
    """An injected runner that answers each command from a script, in order."""

    def __init__(self, *answers: tuple[int, str] | BaseException) -> None:
        self.answers: list[tuple[int, str] | BaseException] = list(answers)
        self.commands: list[tuple[str, ...]] = []
        self.timeouts: list[int] = []

    def __call__(
        self, arguments: tuple[str, ...], timeout: int
    ) -> subprocess.CompletedProcess[str]:
        self.commands.append(arguments)
        self.timeouts.append(timeout)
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
        self.assertEqual(run.timeouts, [key_names.CHECK_TIMEOUT_SECONDS])
        self.assertEqual(errors, "")

    def test_a_misnamed_key_is_renamed_after_the_owner_is_told(self) -> None:
        run = Recorder((3, MISNAMED), (0, RENAMED))

        renamed, errors = _name(run)

        self.assertTrue(renamed)
        self.assertEqual(run.commands, [_command("check"), _command("name")])
        self.assertEqual(
            run.timeouts,
            [key_names.CHECK_TIMEOUT_SECONDS, key_names.RENAME_TIMEOUT_SECONDS],
        )
        self.assertIn('"stdin"', errors)
        self.assertIn("login keychain password", errors)
        self.assertIn('"Remap Signing Keys"', errors)
        self.assertTrue(errors.rstrip().endswith(RENAMED.strip()))

    def test_a_label_alone_is_renamed_silently_even_headless(self) -> None:
        for headless in (False, True):
            with self.subTest(headless=headless):
                run = Recorder((4, LABEL_ONLY), (0, RENAMED))

                renamed, errors = _name(run, headless=headless)

                self.assertTrue(renamed)
                self.assertEqual(run.commands, [_command("check"), _command("name")])
                self.assertEqual(errors, "")

    def test_headless_reports_a_misnamed_key_instead_of_waiting_on_a_dialog(
        self,
    ) -> None:
        run = Recorder((3, MISNAMED))

        with self.assertRaises(key_names.KeyNamingError) as raised:
            _ = _name(run, headless=True)
        self.assertEqual(run.commands, [_command("check")])
        message = str(raised.exception)
        self.assertIn("`make name-signing-keys` in an interactive terminal", message)
        self.assertIn("with REMAP_HEADLESS_TRUST unset", message)
        self.assertIn('macOS dialogs call it "stdin"', message)

    def test_an_inspection_failure_is_never_taken_for_a_misnamed_key(self) -> None:
        run = Recorder((2, "remap-signing-keys: No identity in the keychain has it."))

        with self.assertRaisesRegex(key_names.KeyNamingError, "could not inspect"):
            _ = _name(run)
        self.assertEqual(run.commands, [_command("check")])

    def test_a_stuck_check_says_so_in_words(self) -> None:
        run = Recorder(subprocess.TimeoutExpired("remap-signing-keys", 30))

        with self.assertRaisesRegex(
            key_names.KeyNamingError,
            'did not finish checking the private key of "Remap Local Installer" '
            + "within 30 seconds",
        ):
            _ = _name(run)

    def test_an_unanswered_dialog_says_how_to_resume(self) -> None:
        run = Recorder(
            (3, MISNAMED), subprocess.TimeoutExpired("remap-signing-keys", 120)
        )

        with self.assertRaisesRegex(
            key_names.KeyNamingError, "not answered within two minutes"
        ):
            _ = _name(run)

    def test_a_refused_rename_is_reported(self) -> None:
        run = Recorder(
            (3, MISNAMED), (2, "macOS could not change the key's prompt name")
        )

        with self.assertRaisesRegex(key_names.KeyNamingError, "could not rename"):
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


class TheBuildNeverStopsOnANameTests(unittest.TestCase):
    """A key's name is cosmetic: naming warns, and the build signs regardless."""

    identity: ClassVar[LocalInstallerSigningIdentity] = LocalInstallerSigningIdentity(
        name="Remap Local Installer",
        sha1="B" * 40,
        sha256=SHA256,
        keychain=KEYCHAIN,
    )

    def _build(self, run: Recorder, *, headless: bool = False) -> str:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            renamed = key_names.name_identity_key(
                self.identity, headless=headless, run=run, helper=_helper
            )
        self.assertFalse(renamed)
        return errors.getvalue()

    def test_a_check_that_cannot_inspect_the_key_warns(self) -> None:
        errors = self._build(Recorder((2, "remap-signing-keys: OSStatus -25300")))

        self.assertTrue(errors.startswith("Warning: "))
        self.assertIn("Signing continues.", errors)

    def test_a_stuck_check_warns(self) -> None:
        errors = self._build(
            Recorder(subprocess.TimeoutExpired("remap-signing-keys", 30))
        )

        self.assertIn("did not finish checking", errors)
        self.assertIn("Signing continues.", errors)

    def test_a_misnamed_key_headless_warns_with_how_to_fix_it(self) -> None:
        errors = self._build(Recorder((3, MISNAMED)), headless=True)

        self.assertIn("make name-signing-keys", errors)
        self.assertIn("Signing continues.", errors)

    def test_a_helper_that_does_not_build_warns(self) -> None:
        def broken() -> Path:
            raise key_names.KeyNamingError(
                "could not build remap-signing-keys: no Xcode"
            )

        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            renamed = key_names.name_identity_key(
                self.identity, headless=False, run=Recorder(), helper=broken
            )

        self.assertFalse(renamed)
        self.assertIn("could not build remap-signing-keys", errors.getvalue())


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
                remap_tasks,
                "name_all_keys",
                return_value=inventory.KeyNamingReport(
                    renamed=["Remap Release Installer"]
                ),
            ) as name_all,
            contextlib.redirect_stdout(output),
        ):
            remap_tasks.TASKS["name-signing-keys"]()

        name_all.assert_called_once_with(KEYCHAIN, headless=mock.ANY)
        self.assertIn("Remap Release Installer", output.getvalue())

    def test_the_task_fails_when_it_refused_a_key(self) -> None:
        report = inventory.KeyNamingReport(
            renamed=["Remap Local Installer"],
            refused=['2 identities in the keychain are named "Remap Build Signing"'],
        )
        output = io.StringIO()
        with (
            mock.patch.object(remap_tasks, "require_macos"),
            mock.patch.object(remap_tasks, "login_keychain", return_value=KEYCHAIN),
            mock.patch.object(remap_tasks, "name_all_keys", return_value=report),
            contextlib.redirect_stdout(output),
            self.assertRaisesRegex(RuntimeError, "Remap Build Signing"),
        ):
            remap_tasks.TASKS["name-signing-keys"]()

        self.assertIn("Remap Local Installer", output.getvalue())


ROOT = Path(__file__).resolve().parents[2]
PINNED_SHA1, PINNED_SHA256 = release_signing.certificate_digests(
    ROOT / release_signing.PINNED_CERTIFICATE
)


def _listing(*identities: tuple[str, str]) -> str:
    lines = [
        f'  {index}) {fingerprint} "{name}"'
        for index, (fingerprint, name) in enumerate(identities, start=1)
    ]
    return "Policy: X.509 Basic\n  Matching identities\n" + "\n".join(lines) + "\n"


def _codesign(name: str, sha1: str) -> LocalCodeSigningIdentity:
    return LocalCodeSigningIdentity(name, sha1, sha1 + "0" * 24, KEYCHAIN)


class NameAllKeysTests(unittest.TestCase):
    def _name_all(self, listing: str, run: Recorder) -> inventory.KeyNamingReport:
        with contextlib.redirect_stderr(io.StringIO()):
            return inventory.name_all_keys(
                KEYCHAIN,
                headless=False,
                root=ROOT,
                list_identities=lambda _: listing,
                run=run,
                helper=_helper,
            )

    def test_the_release_key_is_named_only_as_the_pinned_certificate(self) -> None:
        run = Recorder((0, "named"))

        report = self._name_all(_listing((PINNED_SHA1, "Remap Release Installer")), run)

        self.assertEqual(report.refused, [])
        self.assertEqual(
            run.commands,
            [
                (
                    str(TOOL),
                    "check",
                    str(KEYCHAIN),
                    "Remap Release Installer",
                    PINNED_SHA256,
                )
            ],
        )

    def test_an_impostor_named_like_the_release_identity_is_refused(self) -> None:
        run = Recorder()

        report = self._name_all(_listing(("E" * 40, "Remap Release Installer")), run)

        self.assertEqual(run.commands, [])
        self.assertEqual(len(report.refused), 1)
        self.assertIn("is not the certificate pinned at", report.refused[0])

    def test_a_name_that_two_identities_carry_is_refused(self) -> None:
        run = Recorder()
        listing = _listing(
            (PINNED_SHA1, "Remap Release Installer"),
            ("E" * 40, "Remap Release Installer"),
        )

        report = self._name_all(listing, run)

        self.assertEqual(run.commands, [])
        self.assertEqual(len(report.refused), 1)
        self.assertIn(
            '2 identities in the keychain are named "Remap Release Installer"',
            report.refused[0],
        )
        self.assertIn("None of them was renamed", report.refused[0])

    def test_local_identities_are_those_their_resolvers_accept(self) -> None:
        listing = _listing(
            ("2" * 40, "Remap Local Codesign"),
            ("3" * 40, "Someone Else"),
            ("4" * 40, "Remap Build Signing"),
        )
        run = Recorder((0, "named"), (3, "misnamed"), (0, "renamed"))
        resolved = {
            "Remap Local Codesign": _codesign("Remap Local Codesign", "2" * 40),
            "Remap Build Signing": _codesign("Remap Build Signing", "4" * 40),
        }

        def resolve_by_name(_: Path, name: str) -> LocalCodeSigningIdentity:
            return resolved[name]

        with mock.patch.object(
            codesigning, "resolve_identity", side_effect=resolve_by_name
        ) as resolve:
            report = self._name_all(listing, run)

        self.assertEqual(report.renamed, ["Remap Local Codesign"])
        self.assertEqual(
            sorted(call.args[1] for call in resolve.call_args_list),
            ["Remap Build Signing", "Remap Local Codesign"],
        )
        self.assertEqual(
            [command[1:] for command in run.commands],
            [
                ("check", str(KEYCHAIN), "Remap Build Signing", "4" * 40 + "0" * 24),
                ("check", str(KEYCHAIN), "Remap Local Codesign", "2" * 40 + "0" * 24),
                ("name", str(KEYCHAIN), "Remap Local Codesign", "2" * 40 + "0" * 24),
            ],
        )

    def test_an_identity_its_resolver_does_not_accept_is_left_alone(self) -> None:
        run = Recorder()
        with mock.patch.object(
            installer_signing, "resolve_identity", return_value=None
        ):
            report = self._name_all(_listing(("5" * 40, "Remap Local Installer")), run)

        self.assertEqual(run.commands, [])
        self.assertEqual(report.refused, [])
        self.assertEqual(len(report.skipped), 1)
        self.assertIn("not consider it a usable signing identity", report.skipped[0])

    def test_a_resolver_that_refuses_an_identity_is_reported(self) -> None:
        with mock.patch.object(
            installer_signing,
            "resolve_identity",
            side_effect=RuntimeError("multiple usable identities are named it"),
        ):
            report = self._name_all(
                _listing(("5" * 40, "Remap Local Installer")), Recorder()
            )

        self.assertEqual(report.refused, ["multiple usable identities are named it"])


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
