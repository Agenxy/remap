# SPDX-License-Identifier: GPL-3.0-or-later
"""Which account the installed Linux service runs as (ADR-0046)."""

from __future__ import annotations

import grp
import os
import pwd
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tools import remap_linux_install as install
from tools.remap_linux_install import NativeAccount

PERSON = NativeAccount("person", "people", 501)


class ServiceAccountTests(unittest.TestCase):
    """A dedicated account is chosen once and never lost by an update."""

    def choose(
        self,
        operation: str,
        *,
        chosen: str = "",
        unit: str | None = None,
        uid: int = 990,
    ) -> NativeAccount:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "remapd.service"
            if unit is not None:
                _ = path.write_text(unit, encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"REMAP_LINUX_ACCOUNT": chosen}),
                mock.patch.object(install, "INSTALLED_DAEMON_UNIT", path),
                mock.patch.object(install, "REGISTRY_DIRECTORY", path / "none"),
                mock.patch.object(
                    pwd,
                    "getpwnam",
                    return_value=SimpleNamespace(
                        pw_name="remap", pw_uid=uid, pw_gid=uid
                    ),
                ),
                mock.patch.object(
                    grp,
                    "getgrgid",
                    return_value=SimpleNamespace(gr_name="remap"),
                ),
            ):
                return install.service_account(operation, PERSON)

    def test_the_person_is_the_default(self) -> None:
        self.assertEqual(self.choose("install"), PERSON)
        self.assertEqual(self.choose("update"), PERSON)
        self.assertEqual(self.choose("update", unit="[Service]\nUser=person\n"), PERSON)

    def test_a_dedicated_account_survives_an_update(self) -> None:
        dedicated = NativeAccount("remap", "remap", 990)
        self.assertEqual(self.choose("install", chosen="remap"), dedicated)
        self.assertEqual(
            self.choose("update", unit="[Service]\nUser=remap\nGroup=remap\n"),
            dedicated,
        )

    def test_a_reinstall_never_changes_the_account_silently(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            registry = Path(directory)
            owner = registry.stat().st_uid
            keeper = NativeAccount("keeper", "keeper", owner)
            stranger = NativeAccount("stranger", "stranger", owner + 1)
            with (
                mock.patch.dict(os.environ, {"REMAP_LINUX_ACCOUNT": ""}),
                mock.patch.object(install, "REGISTRY_DIRECTORY", registry),
            ):
                self.assertEqual(install.service_account("install", keeper), keeper)
                with self.assertRaisesRegex(RuntimeError, "Remap last ran here as"):
                    _ = install.service_account("install", stranger)
                # An installed Remap is told to update instead, further on.
                with mock.patch.object(install, "INSTALLED_DAEMON_UNIT", registry):
                    _ = install.service_account("install", stranger)
            with (
                mock.patch.dict(os.environ, {"REMAP_LINUX_ACCOUNT": "stranger"}),
                mock.patch.object(install, "REGISTRY_DIRECTORY", registry),
            ):
                self.assertEqual(install.service_account("install", stranger), stranger)

    def test_a_dedicated_service_is_checked_with_administrator_rights(self) -> None:
        dedicated = NativeAccount("remap", "remap", 990)
        command = ("/usr/bin/remap", "--json", "doctor")
        self.assertEqual(install.doctor_command(PERSON, PERSON), command)
        self.assertEqual(
            install.doctor_command(PERSON, dedicated),
            ("/usr/bin/sudo", "-n", "--", *command),
        )

    def test_root_and_unclear_or_missing_accounts_are_refused(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "never runs as root"):
            _ = self.choose("install", chosen="toor", uid=0)
        for unit in ("[Service]\n", "User=a\nUser=b\n"):
            with self.assertRaisesRegex(RuntimeError, "exactly one service account"):
                _ = self.choose("update", unit=unit)
        with (
            mock.patch.dict(os.environ, {"REMAP_LINUX_ACCOUNT": "missing"}),
            mock.patch.object(pwd, "getpwnam", side_effect=KeyError("missing")),
            self.assertRaisesRegex(RuntimeError, "sudo useradd --system"),
        ):
            _ = install.service_account("install", PERSON)


if __name__ == "__main__":
    _ = unittest.main()
