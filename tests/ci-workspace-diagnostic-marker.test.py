#!/usr/bin/env python3
"""Offline tests for the opt-in hosted diagnostic owner marker lifecycle."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOADER = importlib.machinery.SourceFileLoader(
    "ci_workspace_diagnostic_marker", str(ROOT / "tests/ci-workspace-diagnostic-marker.py"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load manual workflow marker helper")
MARKER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MARKER
SPEC.loader.exec_module(MARKER)


class OwnerMarkerLifecycleTests(unittest.TestCase):
    VM_NAME = "owner-approved-hosted-runner"

    def marker_context(self, root: pathlib.Path):
        home = root / "home"
        home.mkdir(mode=0o700)
        output = root / "github-output"
        output.touch(mode=0o600)
        output.chmod(0o600)
        owner = SimpleNamespace(pw_dir=str(home))
        environment = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main",
            "LM_WORKSPACE_DIAGNOSTIC_AUTHORIZED": "yes",
            "GITHUB_OUTPUT": str(output),
        }
        return home, output, owner, environment

    def test_marker_is_private_exactly_bound_and_removed_by_recorded_identity(self):
        with tempfile.TemporaryDirectory(prefix="lm-ci-owner-marker-") as raw:
            home, output, owner, environment = self.marker_context(pathlib.Path(raw))
            with (mock.patch.object(MARKER.pwd, "getpwuid", return_value=owner),
                  mock.patch.dict(os.environ, environment)):
                identity = MARKER.create(self.VM_NAME)
                marker_path = home / ".config/little-mester-vm/disposable-host-marker.json"
                info = marker_path.lstat()
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(info.st_uid, os.getuid())
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                self.assertEqual(info.st_nlink, 1)
                document = json.loads(marker_path.read_text(encoding="ascii"))
                self.assertEqual(document, {
                    "schema": 1,
                    "vm_name": self.VM_NAME,
                    "profile": MARKER.PROFILE,
                    "purpose": MARKER.PURPOSE,
                    "expires_unix": identity["expires_unix"],
                })
                self.assertGreater(identity["expires_unix"], int(MARKER.time.time()))
                self.assertLessEqual(identity["expires_unix"], int(MARKER.time.time()) + 4 * 60 * 60)
                outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
                self.assertEqual(outputs, {key: str(value) for key, value in identity.items()})
                MARKER.remove(
                    self.VM_NAME, device=identity["device"], inode=identity["inode"],
                    digest=identity["sha256"], expires_unix=identity["expires_unix"])
                self.assertFalse(marker_path.exists())

    def test_marker_cleanup_refuses_changed_identity_and_preserves_file(self):
        with tempfile.TemporaryDirectory(prefix="lm-ci-owner-marker-identity-") as raw:
            home, _output, owner, environment = self.marker_context(pathlib.Path(raw))
            with (mock.patch.object(MARKER.pwd, "getpwuid", return_value=owner),
                  mock.patch.dict(os.environ, environment)):
                identity = MARKER.create(self.VM_NAME)
                with self.assertRaises(MARKER.Refused):
                    MARKER.remove(
                        self.VM_NAME, device=identity["device"], inode=identity["inode"] + 1,
                        digest=identity["sha256"], expires_unix=identity["expires_unix"])
                marker_path = home / ".config/little-mester-vm/disposable-host-marker.json"
                self.assertTrue(marker_path.is_file())

    def test_marker_creation_requires_manual_main_branch_affirmative_authorization(self):
        for environment in (
                {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/heads/main",
                 "LM_WORKSPACE_DIAGNOSTIC_AUTHORIZED": "yes"},
                {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/feature",
                 "LM_WORKSPACE_DIAGNOSTIC_AUTHORIZED": "yes"},
                {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                 "LM_WORKSPACE_DIAGNOSTIC_AUTHORIZED": "no"},
        ):
            with self.subTest(environment=environment), mock.patch.dict(os.environ, environment,
                                                                        clear=True):
                with self.assertRaises(MARKER.Refused):
                    MARKER._require_opt_in(self.VM_NAME)

        with (mock.patch.dict(os.environ, {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main",
                "LM_WORKSPACE_DIAGNOSTIC_AUTHORIZED": "yes",
            }, clear=True),
              mock.patch.object(MARKER.os, "geteuid", return_value=0)):
            with self.assertRaises(MARKER.Refused):
                MARKER._require_opt_in(self.VM_NAME)


if __name__ == "__main__":
    unittest.main()
