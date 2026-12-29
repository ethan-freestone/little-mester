"""Pinned source snapshots used by migration tests without Git-ref dependencies."""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent

PROFILE_GUEST_CONTRACT_FILES = (
    "lib/vm/parent-session-contract.py",
    "lib/vm/guest-user-dirs.py",
    "lib/vm/cloud-init-status.py",
    "lib/vm/parent-guest-probes.py",
    "lib/vm/opencode-cli-config.py",
    "agent/opencode/plugins/little-mester-exit-confirm/package.json",
    "agent/opencode/plugins/little-mester-exit-confirm/tui.tsx",
    "agent/opencode/plugins/host-metrics-tui/package.json",
    "agent/opencode/plugins/host-metrics-tui/tui.tsx",
    "agent/opencode/plugins/host-metrics-tui/metrics-endpoint.js",
    "agent/opencode/plugins/host-metrics-tui/metrics-endpoint.d.ts",
    "agent/opencode/plugins/host-metrics-tui/metrics-state.js",
    "agent/opencode/plugins/host-metrics-tui/metrics-state.d.ts",
)

HISTORICAL_SOURCE_FIXTURES = {
    "930be61ec2707b6d8d29c3aaf7f639fc171c4177": {
        "tree_sha": "46c93e91f32a8e8a270553f3bed1cc6b296a1f03",
        "manifest_sha256": "b51bc2e1500d9e8d4412932277cbc968758fd504e7edcfc61fdaf8c02651681a",
        "fixture": "profile-guest-contract-source-930be61e.json",
        "files": PROFILE_GUEST_CONTRACT_FILES,
    },
    "421bb1655a3ddac3c8772ba8a482ab155740b9c7": {
        "tree_sha": "29ca677ad1d27f40343bdeae504d3acab9391d1c",
        "manifest_sha256": "63bc5eb03bd8fdde518d43ddffe1843e7bdca60b3b4c8a261c61fad66c7c3bed",
        "fixture": "profile-guest-contract-source-421bb165.json",
        "files": PROFILE_GUEST_CONTRACT_FILES,
    },
    "d4e41a1bc458dbe5b51a2da02de16bc09a0b6bba": {
        "tree_sha": "17728cd93a4aa6ce8c0eee1a89c17cfd7f13620d",
        "manifest_sha256": "8a8cf028dd6cf1ce152749b6ba08c8038a06fdd56a4ced6fb0faafc1f83cf8ca",
        "fixture": "historical-control-source-d4e41a1b.json",
        "files": (
            "lib/vm/profile-control-core.py",
            "lib/vm/profile-control.py",
            "lib/vm/profile-virtiofs-root.json",
            "lib/vm/runtime-root.py",
            "lib/vm/system-vm-workspace.py",
            "lib/vm/vm-code-lock.py",
            "lib/vm/vm-instance.py",
            "lib/vm/browser-auth-session.py",
            "lib/vm/callback-listener.py",
            "lib/vm/vm-stage-reporting.py",
            "sudoers/little-mester-vm-profile-control",
            "systemd-tmpfiles/little-mester-vm-control.conf",
            "systemd/little-mester-vm-metrics.service.d/95-profile-exclusion.conf",
            "systemd/little-mester-vm-proxy.service.d/95-profile-exclusion.conf",
            "systemd/little-mester-vm-workspace.service.d/95-profile-exclusion.conf",
            "systemd/little-mester-vm.service.d/95-profile-exclusion.conf",
            "tools/vm-system-install",
        ),
    },
    "3582061d95434849395acdff9fc1a7b2af05937f": {
        "tree_sha": "8ed1f8f3cbf36b741a4b78494c5973ea2c78d721",
        "manifest_sha256": "2bfa5b93ab00294218b67d84df46ef6d61f1a4ff48f020677e8e363e957cdbc1",
        "fixture": "historical-control-source-3582061d.json",
        "files": (
            "lib/vm/profile-control-core.py",
            "lib/vm/profile-control.py",
            "lib/vm/profile-virtiofs-root.json",
            "lib/vm/runtime-root.py",
            "lib/vm/system-vm-workspace.py",
            "lib/vm/vm-code-lock.py",
            "lib/vm/vm-instance.py",
            "sudoers/little-mester-vm-profile-control",
            "systemd-tmpfiles/little-mester-vm-control.conf",
            "systemd/little-mester-vm-metrics.service.d/95-profile-exclusion.conf",
            "systemd/little-mester-vm-proxy.service.d/95-profile-exclusion.conf",
            "systemd/little-mester-vm-workspace.service.d/95-profile-exclusion.conf",
            "systemd/little-mester-vm.service.d/95-profile-exclusion.conf",
            "tools/vm-system-install",
        ),
    },
}


def decode_source_fixture(runtime_sha: str, fixture: dict) -> dict[str, tuple[bytes, int]]:
    """Validate exact historical source identity, inventory, modes and bytes."""
    expected = HISTORICAL_SOURCE_FIXTURES.get(runtime_sha)
    if expected is None:
        raise ValueError(f"unsupported historical source fixture: {runtime_sha}")
    if not isinstance(fixture, dict) or set(fixture) != {
            "schema_version", "runtime_sha", "tree_sha", "files"}:
        raise ValueError("historical source fixture has an invalid manifest shape")
    if fixture["schema_version"] != 1 or fixture["runtime_sha"] != runtime_sha:
        raise ValueError("historical source fixture runtime identity mismatch")
    canonical = json.dumps(fixture, sort_keys=True, separators=(",", ":")).encode("ascii")
    if hashlib.sha256(canonical).hexdigest() != expected["manifest_sha256"]:
        raise ValueError("historical source fixture manifest digest mismatch")
    if fixture["tree_sha"] != expected["tree_sha"]:
        raise ValueError("historical source fixture tree identity mismatch")
    rows = fixture["files"]
    expected_paths = set(expected["files"])
    if not isinstance(rows, dict) or set(rows) != expected_paths:
        raise ValueError("historical source fixture path inventory mismatch")

    result = {}
    for relative in expected["files"]:
        row = rows[relative]
        if not isinstance(row, dict) or set(row) != {
                "git_mode", "git_blob_sha", "size", "sha256", "content_b64"}:
            raise ValueError(f"historical source fixture entry is invalid: {relative}")
        if row["git_mode"] not in ("100644", "100755"):
            raise ValueError(f"historical source fixture mode is invalid: {relative}")
        try:
            content = base64.b64decode(row["content_b64"], validate=True)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"historical source fixture encoding is invalid: {relative}") from exc
        if row["size"] != len(content):
            raise ValueError(f"historical source fixture size mismatch: {relative}")
        if hashlib.sha256(content).hexdigest() != row["sha256"]:
            raise ValueError(f"historical source fixture digest mismatch: {relative}")
        blob_sha = hashlib.sha1(
            b"blob " + str(len(content)).encode("ascii") + b"\0" + content).hexdigest()
        if blob_sha != row["git_blob_sha"]:
            raise ValueError(f"historical source fixture Git blob mismatch: {relative}")
        mode = 0o755 if row["git_mode"] == "100755" else 0o644
        result[relative] = (content, mode)
    return result


def load_source_fixture(runtime_sha: str) -> dict[str, tuple[bytes, int]]:
    expected = HISTORICAL_SOURCE_FIXTURES.get(runtime_sha)
    if expected is None:
        raise ValueError(f"unsupported historical source fixture: {runtime_sha}")
    path = ROOT / "tests/fixtures" / expected["fixture"]
    return decode_source_fixture(runtime_sha, json.loads(path.read_text(encoding="ascii")))
