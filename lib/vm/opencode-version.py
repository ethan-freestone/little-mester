#!/usr/bin/env python3
"""Authoritative exact OpenCode version for managed VM integrations."""

from __future__ import annotations

import re


SUPPORTED_VERSION = "2.6.7"
if re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                SUPPORTED_VERSION) is None:
    raise RuntimeError("supported OpenCode version must be an exact stable semver")

PACKAGE_NAME = "@opencode/cli"
PACKAGE_SPEC = f"{PACKAGE_NAME}@{SUPPORTED_VERSION}"
EXPECTED_EXECUTABLE_OUTPUT = f"opencode v{SUPPORTED_VERSION}"

# npm registry SRI for the release artifacts selected by the guest package's
# Linux x64 postinstall path. The guest installer verifies these before npm
# installs the exact version; npm then verifies each downloaded tarball against
# registry metadata while unpacking it.
PACKAGE_TARBALL_SRI = (
    "sha512-T+EDqxKaa84+A3nfkIGPg6V6GTpHe8lCbeSGCMDELCbX3D9B+IzOW4+i9diM8sOx"
    "45HVUWwgrtdYBTQQz3cTkA==")
LINUX_X64_TARBALL_SRI = (
    "sha512-4pfpm0qmYurFPWJe30ev/hw6BTub0mgdLkBgqukTsQxwOh/DIF0erJsB0mSbT6VSM"
    "JS8i/ZyHlMOQVAvSfbvRA==")
LINUX_X64_BASELINE_TARBALL_SRI = (
    "sha512-Eyx9g0Exkm1EukCL8FWOSwBVfuNxOUHBJz/hsJjizjj+oBD86utXfJ8cs9ucGoJ+"
    "vippZe3UfqFSaQS6+39RmA==")

# Declarative managed-component contract consumed by the fixed profile updater.
# The updater implements only this enumerated adapter; these records describe
# verified upstream inputs and recognized historical package identities.  The
# npm lifecycle script is never executed by the privileged materializer.
MANAGED_COMPONENT_CONTRACT = {
    "schema_version": 1,
    "components": [{
        "component_id": "opencode",
        "adapter": "opencode-npm-linux-x64-v1",
        "version": "2.6.7",
        "package_name": "@opencode/cli",
        "layout": "npm-global-opencode-cli-v1",
        "platform": "linux-x64-glibc",
        "expected_version_output": "opencode v2.6.7",
        "accepted_source_versions": ["2.2.5", "2.6.7"],
        "data_compatibility": {
            "id": "opencode-db-forward-v1",
            "no_binary_rollback_after_first_launch": True,
        },
        "artifacts": [
            {
                "role": "cli-package",
                "name": "@opencode/cli",
                "version": "2.6.7",
                "url": "https://registry.npmjs.org/@opencode/cli/-/cli-2.6.7.tgz",
                "integrity": "sha512-T+EDqxKaa84+A3nfkIGPg6V6GTpHe8lCbeSGCMDELCbX3D9B+IzOW4+i9diM8sOx45HVUWwgrtdYBTQQz3cTkA==",
                "length": 3299,
                "members": [
                    {"path": "package/package.json", "length": 1001, "mode": 0o755},
                    {"path": "package/bin/opencode.exe", "length": 229, "mode": 0o755},
                    {"path": "package/postinstall.mjs", "length": 8012, "mode": 0o755},
                ],
            },
            {
                "role": "linux-x64-package",
                "name": "@opencode/cli-linux-x64",
                "version": "2.6.7",
                "url": "https://registry.npmjs.org/@opencode/cli-linux-x64/-/cli-linux-x64-2.6.7.tgz",
                "integrity": "sha512-4pfpm0qmYurFPWJe30ev/hw6BTub0mgdLkBgqukTsQxwOh/DIF0erJsB0mSbT6VSMJS8i/ZyHlMOQVAvSfbvRA==",
                "length": 129175655,
                "members": [
                    {"path": "package/package.json", "length": 272, "mode": 0o755},
                    {"path": "package/bin/opencode", "length": 271288496, "mode": 0o755},
                ],
            },
            {
                "role": "linux-x64-baseline-package",
                "name": "@opencode/cli-linux-x64-baseline",
                "version": "2.6.7",
                "url": "https://registry.npmjs.org/@opencode/cli-linux-x64-baseline/-/cli-linux-x64-baseline-2.6.7.tgz",
                "integrity": "sha512-Eyx9g0Exkm1EukCL8FWOSwBVfuNxOUHBJz/hsJjizjj+oBD86utXfJ8cs9ucGoJ+vippZe3UfqFSaQS6+39RmA==",
                "length": 129175642,
                "members": [
                    {"path": "package/package.json", "length": 281, "mode": 0o755},
                    {"path": "package/bin/opencode", "length": 271288496, "mode": 0o755},
                ],
            },
        ],
    }],
}
