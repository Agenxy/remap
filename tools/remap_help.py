#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: GPL-3.0-or-later
# /// script
# requires-python = ">=3.14"
# dependencies = []
# ///
"""Stable Make-facing help for Remap's typed task runner."""

from __future__ import annotations


def print_task_help() -> None:
    """Print the complete development and installation task catalog."""
    print(
        """Remap development

  make setup-install Install only the pinned tools needed for native install
  make setup         Install all pinned contributor and browser tools
  make format        Format first-party Rust, Swift, Python, and TypeScript code
  make check         Run the development gate without installation or signing trust
  make release-check Add release audits, signed native image and install checks
  make test          Run Rust, Swift, Python, and browser development tests
  make quality       Enforce structural and repository policy
  make dependencies  Audit advisories, licenses, sources, and versions
  make docs          Build warning-free API documentation
  make package-macos Build the target-Mac-self-signed installer (release key required)
  make install-package-macos Verify, root-pin, and install REMAP_MACOS_PACKAGE
  make name-signing-keys     Name each Remap signing key after its identity
  make rehearsal-publish     Build a rehearsal and publish it to REMAP_REHEARSAL_ROOT
  make rehearsal-key         Create the rehearsal Enclave key and write its pin, once
  make release-evidence        Build crates and create unsigned local evidence
  make release-evidence-verify Verify existing crate bytes and evidence
  make install       Preview, install, activate, and verify native Remap
  make update        Preview and transactionally update native Remap
  make recover       Preview lifecycle recovery and verified crash cleanup
  make uninstall     Remove native Remap while preserving user data
  make install-cli   Install only the portable remap CLI for development
  make install-check Verify CLI install and uninstall in an isolated prefix
  make run-macos     Build and launch a project-local native Remap.app
  make verify-macos  Build, launch, and prove the native app remains running

CLI-only installation defaults to PREFIX=~/.local. Native installation asks
for administrator approval. macOS requires a reviewed Xcode build listed in
platforms/macos/XCODE_VERSION. Linux selects exactly one supported primary DNS
link; otherwise use REMAP_LINUX_LINK=<interface index> from its typed candidate
list. The index identifies the host interface whose DNS scope Remap will own.
REMAP_LINUX_ACCOUNT=<account> runs the service as that account, not yours. See
docs/tutorials/first-map-linux.md for the complete native workflow."""
    )
