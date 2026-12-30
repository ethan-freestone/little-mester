#!/usr/bin/env python3
"""Behavioral contracts for the read-only GitHub Actions evidence CLI."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/gh-actions-evidence.py"
SPEC = importlib.util.spec_from_file_location("gh_actions_evidence", SCRIPT)
assert SPEC and SPEC.loader
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)

SOURCE_SHA = "c" * 40
BASE_SHA = "b" * 40
MERGE_SHA = "d" * 40


class EvidenceCliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="gh-actions-evidence-")
        self.root = pathlib.Path(self.temporary.name)
        self.evidence_root = self.root / "evidence"
        self.evidence_root.mkdir(mode=0o700)

    def tearDown(self):
        active_fd = EVIDENCE.ACTIVE_EVIDENCE_ROOT_FD
        EVIDENCE.ACTIVE_EVIDENCE_ROOT = None
        EVIDENCE.ACTIVE_EVIDENCE_ROOT_FD = None
        if active_fd is not None:
            os.close(active_fd)
        self.temporary.cleanup()

    def test_default_evidence_root_uses_xdg_state_with_home_fallback(self):
        xdg_state = self.root / "xdg-state"
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg_state)}, clear=True):
            self.assertEqual(
                EVIDENCE.default_evidence_root(),
                xdg_state / "little-mester" / "gh-actions-evidence",
            )
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "relative/state"}, clear=True):
            self.assertEqual(
                EVIDENCE.default_evidence_root(),
                pathlib.Path.home() / ".local" / "state"
                / "little-mester" / "gh-actions-evidence",
            )

    def test_evidence_root_requires_private_owned_directory_and_approved_containment(self):
        approved = self.root / "approved"
        with mock.patch.object(EVIDENCE, "APPROVED_EVIDENCE_ROOT", approved):
            outside = self.root / "outside"
            with self.assertRaises(EVIDENCE.EvidenceError):
                EVIDENCE.prepare_evidence_root(outside, allow_outside=False)

            root = EVIDENCE.prepare_evidence_root(
                approved / "candidate", allow_outside=False)
            self.assertEqual(root.stat().st_uid, os.getuid())
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)

            root.chmod(0o750)
            with self.assertRaises(EVIDENCE.EvidenceError):
                EVIDENCE.prepare_evidence_root(root, allow_outside=False)
            root.chmod(0o700)
            with mock.patch.object(EVIDENCE.os, "getuid", return_value=os.getuid() + 1):
                with self.assertRaises(EVIDENCE.EvidenceError):
                    EVIDENCE.prepare_evidence_root(root, allow_outside=False)

    def test_evidence_root_rejects_symlinks_even_with_explicit_outside_approval(self):
        target = self.root / "target"
        target.mkdir(mode=0o700)
        link = self.root / "linked-evidence"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "symlink"):
            EVIDENCE.prepare_evidence_root(link, allow_outside=True)

    def test_evidence_root_rejects_parent_traversal_before_normalization(self):
        target = self.root / "target"
        nested = target / "nested"
        nested.mkdir(parents=True, mode=0o700)
        link = self.root / "linked-state"
        link.symlink_to(nested, target_is_directory=True)
        explicit_root = link / ".." / "selected"

        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "unsafe parent component"):
            EVIDENCE.prepare_evidence_root(explicit_root, allow_outside=True)
        self.assertFalse((self.root / "selected").exists())
        self.assertFalse((target / "selected").exists())

        xdg_state = link / ".."
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg_state)}, clear=True):
            default_root = EVIDENCE.default_evidence_root()
            self.assertIn("..", default_root.parts)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "unsafe parent component"):
                EVIDENCE.prepare_evidence_root(default_root, allow_outside=True)
        self.assertFalse((self.root / "little-mester").exists())
        self.assertFalse((target / "little-mester").exists())

    def test_evidence_path_entrypoints_reject_parent_traversal(self):
        EVIDENCE.prepare_evidence_root(self.evidence_root, allow_outside=True)
        target = self.evidence_root / "real-output"
        nested = target / "nested"
        nested.mkdir(parents=True, mode=0o700)
        linked = self.evidence_root / "linked-output"
        linked.symlink_to(nested, target_is_directory=True)
        unsafe = linked / ".." / "selected"

        self.assertFalse(EVIDENCE.within(unsafe, self.evidence_root))
        calls = (
            lambda: EVIDENCE.resolve_input_path(unsafe / "input.txt", self.evidence_root),
            lambda: EVIDENCE.read_evidence_file(unsafe / "input.txt"),
            lambda: EVIDENCE.output_path(unsafe, self.evidence_root),
            lambda: EVIDENCE.ensure_private_dir(unsafe),
            lambda: EVIDENCE.private_write(unsafe / "output.txt", b"must not write"),
            lambda: EVIDENCE._open_evidence_directory(unsafe, create=True),
        )
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaisesRegex(EVIDENCE.EvidenceError, "unsafe parent component"):
                    call()

        self.assertFalse((self.evidence_root / "selected").exists())
        self.assertFalse((target / "selected").exists())

    def test_evidence_writes_refuse_root_replacement_after_validation(self):
        root = self.root / "pinned-evidence"
        root.mkdir(mode=0o700)
        EVIDENCE.prepare_evidence_root(root, allow_outside=True)
        moved = self.root / "pinned-evidence-original"
        root.rename(moved)
        root.mkdir(mode=0o700)

        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed after it was validated"):
            EVIDENCE.private_write(root / "should-not-appear.txt", b"private evidence\n")
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed after it was validated"):
            EVIDENCE.read_evidence_file(root / "existing.txt")

        self.assertFalse((root / "should-not-appear.txt").exists())
        self.assertFalse((moved / "should-not-appear.txt").exists())

    def test_evidence_input_is_opened_beneath_the_pinned_root_without_following_replacements(self):
        root = self.root / "pinned-input"
        root.mkdir(mode=0o700)
        EVIDENCE.prepare_evidence_root(root, allow_outside=True)
        input_path = root / "run-1" / "logs" / "job.log"
        EVIDENCE.ensure_private_dir(input_path.parent)
        input_path.write_text("approved evidence\n", encoding="utf-8")
        outside = self.root / "outside-secret.txt"
        outside.write_text("must not be read\n", encoding="utf-8")

        validated = EVIDENCE.resolve_input_path(input_path, root)
        self.assertEqual(EVIDENCE.read_evidence_file(validated), b"approved evidence\n")
        input_path.unlink()
        input_path.symlink_to(outside)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "cannot open evidence input safely"):
            EVIDENCE.read_evidence_file(validated)
        self.assertNotIn("must not be read", str(validated))

    def test_evidence_input_rejects_special_files_without_blocking(self):
        root = self.root / "special-input"
        root.mkdir(mode=0o700)
        EVIDENCE.prepare_evidence_root(root, allow_outside=True)
        fifo = root / "blocked.log"
        os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "not a private regular file"):
            EVIDENCE.read_evidence_file(fifo)

    def test_offline_archive_commands_work_without_credentials_or_environment_fallback(self):
        archive = self.evidence_root / "selected.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("job/log.txt", "candidate evidence\n")
        text_file = self.evidence_root / "selected/log.txt"
        text_file.parent.mkdir(mode=0o700)
        text_file.write_text("candidate evidence\n", encoding="utf-8")
        environment = os.environ.copy()
        environment.pop("GH_TOKEN", None)

        commands = (
            ["archive-list", "--archive", str(archive)],
            ["archive-extract", "--archive", str(archive), "--member", "job/log.txt"],
            ["search", "--path", str(text_file), "--term", "candidate"],
        )
        for command in commands:
            with self.subTest(command=command[0]):
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), "--evidence-root", str(self.evidence_root),
                     "--allow-outside", *command],
                    cwd=ROOT, env=environment, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)

        environment["GH_TOKEN"] = "synthetic-environment-token-must-not-be-used"
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--evidence-root", str(self.evidence_root),
             "--allow-outside", "archive-list", "--archive", str(archive)],
            cwd=ROOT, env=environment, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(environment["GH_TOKEN"], result.stdout + result.stderr)
        self.assertEqual(archive.read_bytes()[:4], b"PK\x03\x04")
        self.assertEqual(text_file.read_text(encoding="utf-8"), "candidate evidence\n")

    def test_archive_extract_rejects_symlinked_output_directory_inside_root(self):
        EVIDENCE.prepare_evidence_root(self.evidence_root, allow_outside=True)
        archive = self.evidence_root / "selected.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("job/log.txt", "candidate evidence\n")
        target = self.evidence_root / "real-output"
        target.mkdir(mode=0o700)
        linked_output = self.evidence_root / "linked-output"
        linked_output.symlink_to(target, target_is_directory=True)
        args = SimpleNamespace(
            member=["job/log.txt"],
            member_regex=None,
            out_dir=linked_output / "selected",
            archive=[archive],
        )

        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "cannot open private evidence directory safely"):
            EVIDENCE.command_archive_extract(self.evidence_root, args, ())
        self.assertFalse((target / "selected").exists())

    def test_archive_extract_rejects_parent_traversal_before_path_normalization(self):
        EVIDENCE.prepare_evidence_root(self.evidence_root, allow_outside=True)
        archive = self.evidence_root / "selected.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("job/log.txt", "candidate evidence\n")
        target = self.evidence_root / "real-output"
        target.mkdir(mode=0o700)
        linked_output = self.evidence_root / "linked-output"
        linked_output.symlink_to(target, target_is_directory=True)
        args = SimpleNamespace(
            member=["job/log.txt"],
            member_regex=None,
            out_dir=linked_output / ".." / "selected",
            archive=[archive],
        )

        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "unsafe parent component"):
            EVIDENCE.command_archive_extract(self.evidence_root, args, ())
        self.assertFalse((self.evidence_root / "selected").exists())

    def test_evidence_outputs_are_retained_across_separate_invocations(self):
        run_root = self.evidence_root / "run-previous"
        run_root.mkdir(mode=0o700)
        run_root.chmod(0o700)
        logs_root = run_root / "logs"
        logs_root.mkdir(mode=0o700)
        logs_root.chmod(0o700)
        historical = logs_root / "snapshot.log"
        original = "retained evidence from a prior run\n"
        historical.write_text(original, encoding="utf-8")
        historical.chmod(0o600)
        environment = os.environ.copy()

        for _ in range(2):
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--evidence-root", str(self.evidence_root),
                 "--allow-outside", "search", "--path", str(historical), "--term", "retained"],
                cwd=ROOT, env=environment, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(historical.is_file())
            self.assertEqual(historical.read_text(encoding="utf-8"), original)

    def test_online_commands_require_explicit_absolute_secrets_file(self):
        with mock.patch.object(EVIDENCE, "GitHubAPI") as api:
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "require --secrets-file"):
                EVIDENCE.main([
                    "--evidence-root", str(self.evidence_root), "--allow-outside", "runs"])
            relative = pathlib.Path("relative-secrets.env")
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "absolute path"):
                EVIDENCE.main([
                    "--evidence-root", str(self.evidence_root), "--allow-outside",
                    "--secrets-file", str(relative), "runs"])
        api.assert_not_called()

    def test_online_token_is_read_only_from_explicit_file_and_never_printed(self):
        secret = "synthetic-gh-token-that-must-not-be-output"
        secrets_file = self.root / "secrets.env"
        secrets_file.write_text(f"GH_TOKEN='{secret}'\n", encoding="utf-8")
        api_instance = SimpleNamespace(secrets=(secret,))
        output = io.StringIO()
        environment = {**os.environ, "GH_TOKEN": "ignored-environment-token"}
        with (mock.patch.object(EVIDENCE, "GitHubAPI", return_value=api_instance) as api,
              mock.patch.object(EVIDENCE, "list_runs", return_value=0),
              mock.patch.dict(os.environ, environment),
              contextlib.redirect_stdout(output)):
            result = EVIDENCE.main([
                "--evidence-root", str(self.evidence_root), "--allow-outside",
                "--secrets-file", str(secrets_file), "runs"])

        self.assertEqual(result, 0)
        self.assertEqual(api.call_args.args[1], secret)
        self.assertEqual(api.call_args.args[2], (secret,))
        self.assertNotIn(secret, output.getvalue())
        self.assertNotIn(environment["GH_TOKEN"], output.getvalue())

    def test_historical_provenance_uses_run_refs_and_logged_merge_not_live_pr(self):
        log = self.evidence_root / "provenance.txt"
        log.write_text(
            f"2026-12-17T13:56:53.1705734Z source_head_sha={SOURCE_SHA}\n"
            f"2026-12-17T13:56:53.1706374Z workflow_sha={MERGE_SHA}\n"
            "2026-12-17T13:56:53.1707000Z event=START\n"
            "##[debug] event=push\n"
            "2026-12-17T13:56:53.1708000Z event=pull_request\n"
            "2026-12-17T13:56:53.1709000Z event=END\n"
            f"2026-12-17T13:56:53.1710000Z pr_merge_commit_second_parent={SOURCE_SHA}\n",
            encoding="utf-8")

        class API:
            secrets = ()

            def __init__(self):
                self.paths = []

            def get_json(self, path):
                self.paths.append(path)
                if path == "/actions/runs/123":
                    return {
                        "id": 123, "run_number": 385, "run_attempt": 1,
                        "event": "pull_request", "status": "completed",
                        "conclusion": "failure", "head_sha": SOURCE_SHA,
                        "pull_requests": [{
                            "number": 25,
                            "head": {"ref": "feature", "sha": SOURCE_SHA},
                            "base": {"ref": "main", "sha": BASE_SHA},
                        }],
                    }
                if path == f"/commits/{MERGE_SHA}":
                    return {"sha": MERGE_SHA, "parents": [
                        {"sha": BASE_SHA}, {"sha": SOURCE_SHA}]}
                raise AssertionError(f"unexpected historical API path: {path}")

        api = API()
        args = SimpleNamespace(run_id="123", pr=25, sha=SOURCE_SHA, log=[log])
        stdout = io.StringIO()
        with (mock.patch.object(EVIDENCE, "get_jobs", return_value=[]),
              contextlib.redirect_stdout(stdout)):
            self.assertEqual(EVIDENCE.command_provenance(
                api, self.root, self.evidence_root, args), 0)

        result = json.loads(stdout.getvalue())
        self.assertTrue(result["logged_provenance_exact"])
        self.assertEqual(result["historical_workflow_sha"], MERGE_SHA)
        self.assertEqual(result["historical_workflow_commit_parents"], [BASE_SHA, SOURCE_SHA])
        self.assertIn(f"/commits/{MERGE_SHA}", api.paths)
        self.assertFalse(any(path.startswith("/pulls/") for path in api.paths))

    def test_timestamp_normalization_preserves_conflict_and_redaction_handling(self):
        other_source = "e" * 40
        log = self.evidence_root / "conflicting-provenance.txt"
        log.write_text(
            f"2026-12-17T13:56:53.1705734Z source_head_sha={SOURCE_SHA}\n"
            f"2026-12-17T13:56:53.1706374Z source_head_sha={other_source}\n"
            "2026-12-17T13:56:53.1707000Z workflow_sha=[REDACTED]\n"
            "2026-12-17T13:56:53.1708000Z event=END\n",
            encoding="utf-8")

        values = EVIDENCE.provenance_log_values([log], self.evidence_root, ())
        self.assertEqual(values["source_head_sha"], [SOURCE_SHA, other_source])
        self.assertEqual(values["workflow_sha"], [])
        self.assertEqual(values["event"], [])

    def test_artifact_download_does_not_claim_attempt_without_artifact_metadata(self):
        archive_data = io.BytesIO()
        with zipfile.ZipFile(archive_data, "w") as output:
            output.writestr("diagnostic.txt", "bounded evidence\n")

        class API:
            secrets = ()

            def get_json(self, path):
                if path != "/actions/runs/123/artifacts?per_page=100&page=1":
                    raise AssertionError(f"unexpected artifact API path: {path}")
                return {"artifacts": [{
                    "id": 456, "name": "diagnostic", "expired": False,
                    "workflow_run": {"id": 123, "head_sha": SOURCE_SHA},
                }]}

            def download_archive(self, path, _temp_dir, _max_bytes):
                if path != "/actions/artifacts/456/zip":
                    raise AssertionError(f"unexpected artifact download path: {path}")
                return archive_data.getvalue(), "objects.githubusercontent.com", "application/zip"

        args = EVIDENCE.build_parser().parse_args([
            "artifact-download", "--run-id", "123", "--name", "diagnostic"])
        self.assertFalse(hasattr(args, "attempt"))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            EVIDENCE.command_artifact_download(API(), self.evidence_root, args)
        result = json.loads(output.getvalue())["downloaded_artifacts"][0]
        self.assertEqual(result["attempt_attribution"], "not provided by artifact metadata")
        self.assertIn("run-123/artifacts/artifact-456-", result["sanitized_archive"])
        self.assertNotIn("attempt-", result["sanitized_archive"])

    def test_historical_commit_lookup_failure_is_reported_as_unknown(self):
        log = self.evidence_root / "provenance.txt"
        log.write_text(
            f"source_head_sha={SOURCE_SHA}\nworkflow_sha={MERGE_SHA}\n"
            "event=pull_request\n"
            f"pr_merge_commit_second_parent={SOURCE_SHA}\n",
            encoding="utf-8")

        class API:
            secrets = ()

            def get_json(self, path):
                if path == "/actions/runs/123":
                    return {
                        "id": 123, "event": "pull_request", "head_sha": SOURCE_SHA,
                        "pull_requests": [{
                            "number": 25, "head": {"sha": SOURCE_SHA},
                            "base": {"sha": BASE_SHA},
                        }],
                    }
                raise EVIDENCE.EvidenceError("historical commit unavailable")

        output = io.StringIO()
        args = SimpleNamespace(run_id="123", pr=25, sha=SOURCE_SHA, log=[log])
        with (mock.patch.object(EVIDENCE, "get_jobs", return_value=[]),
              contextlib.redirect_stdout(output)):
            EVIDENCE.command_provenance(API(), self.root, self.evidence_root, args)
        result = json.loads(output.getvalue())
        self.assertIsNone(result["historical_workflow_commit_matches"])
        self.assertIsNone(result["historical_merge_second_parent_matches_source"])
        self.assertFalse(result["logged_provenance_exact"])


if __name__ == "__main__":
    unittest.main()
