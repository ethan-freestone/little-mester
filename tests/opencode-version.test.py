#!/usr/bin/env python3
"""Parity tests for the exact managed OpenCode version policy."""

from __future__ import annotations

import importlib.util
import pathlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


POLICY = load("opencode_version", ROOT / "lib/vm/opencode-version.py")
BOOTSTRAP = load("opencode_version_guest_bootstrap", ROOT / "lib/vm/guest-bootstrap.py")
CONTRACT = load("opencode_version_parent_contract", ROOT / "lib/vm/parent-session-contract.py")
COMPATIBILITY = load("opencode_version_compatibility", ROOT / "lib/vm/guest-compatibility.py")


class OpenCodeVersionPolicyTests(unittest.TestCase):
    def test_policy_is_exact_stable_semver_with_locked_artifact_integrity(self):
        self.assertRegex(POLICY.SUPPORTED_VERSION,
                         r"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
        for value in (POLICY.PACKAGE_TARBALL_SRI,
                      POLICY.LINUX_X64_TARBALL_SRI,
                      POLICY.LINUX_X64_BASELINE_TARBALL_SRI):
            self.assertRegex(value, r"\Asha512-[A-Za-z0-9+/]{86}==\Z")

    def test_provisioning_and_readiness_consume_same_policy(self):
        script = BOOTSTRAP.provision_script(
            1000, "disk", "/usr/local/libexec/lm-guest-user-dirs.py")
        self.assertIn(POLICY.PACKAGE_SPEC, script)
        self.assertIn(POLICY.PACKAGE_TARBALL_SRI, script)
        self.assertIn(POLICY.LINUX_X64_TARBALL_SRI, script)
        self.assertIn(POLICY.LINUX_X64_BASELINE_TARBALL_SRI, script)
        self.assertIn(POLICY.EXPECTED_EXECUTABLE_OUTPUT, script)
        self.assertIn(POLICY.EXPECTED_EXECUTABLE_OUTPUT,
                      CONTRACT.readiness_checks())
        self.assertEqual(COMPATIBILITY.OPENCODE_VERSION, POLICY.SUPPORTED_VERSION)

    def test_legacy_seed_fails_closed_on_artifact_or_version_drift(self):
        generated = BOOTSTRAP.build_legacy_parent_base(
            name="candidate", uid=1000, ssh_key="ssh-ed25519 AAAA fixture")
        command = generated["runcmd"][0][2]
        self.assertIn(POLICY.PACKAGE_TARBALL_SRI, command)
        self.assertIn(POLICY.LINUX_X64_TARBALL_SRI, command)
        self.assertIn(POLICY.LINUX_X64_BASELINE_TARBALL_SRI, command)
        self.assertIn(POLICY.EXPECTED_EXECUTABLE_OUTPUT, command)


if __name__ == "__main__":
    unittest.main()
