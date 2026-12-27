# SPDX-License-Identifier: GPL-3.0-or-later
"""How a failure of the native Linux helper reaches the person."""

from __future__ import annotations

import json
import unittest

from tools.remap_linux_protocol import helper_error


class LinuxHelperErrorTests(unittest.TestCase):
    """Quote the helper or sudo exactly, and nothing untrusted."""

    def test_helper_error_rejects_unknown_v1_fields(self) -> None:
        document: dict[str, object] = {
            "command": "status",
            "error": {
                "category": "permission_denied",
                "hint": "request authorization",
                "message": "root is required",
            },
            "ok": False,
            "schemaVersion": 1,
        }
        encoded = json.dumps(document).encode()
        self.assertIn("permission_denied", helper_error(encoded, 1))
        warned = b"sudo: unable to resolve host lab\n" + encoded + b"\n"
        self.assertIn("permission_denied", helper_error(warned, 1))
        document["unknown"] = True
        self.assertIn(
            "no valid diagnostic", helper_error(json.dumps(document).encode(), 1)
        )

    def test_helper_error_quotes_sudo_when_the_helper_never_started(self) -> None:
        denied = b"sudo: unable to execute /usr/lib/x: Permission denied\n"
        self.assertTrue(
            helper_error(denied, 1).endswith(
                "no valid diagnostic: sudo: unable to execute /usr/lib/x: "
                + "Permission denied"
            )
        )
        for untrusted in (b"other: text", b"sudo: a\nsudo: b", b"sudo: " + b"x" * 600):
            self.assertTrue(helper_error(untrusted, 1).endswith("no valid diagnostic"))
        self.assertNotIn("\x1b", helper_error(b"sudo: \x1b[2J", 1))


if __name__ == "__main__":
    _ = unittest.main()
