#!/usr/bin/env python3
"""Exercise bounded apt setup and the two hosted KVM workflow call sites."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/ci-kvm-host-dependencies.sh"


class HostAptSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ci-kvm-host-apt-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.args_file = self.root / "apt-args"
        self.opt_metadata = self.root / "opt-metadata"
        self.opt_metadata.write_text("0:0:777:directory\n", encoding="ascii")
        self.opt_chmod_log = self.root / "opt-chmod-log"
        self.events = self.root / "events"
        self._executable("sudo", """#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == -n ]]
shift
case "${1:-}" in
  /usr/bin/stat)
    [[ "${2:-}" == -c && "${4:-}" == -- && "${5:-}" == /opt ]]
    cat "$FAKE_OPT_METADATA_FILE"
    ;;
  /usr/bin/chmod)
    [[ "${2:-}" == go-w && "${3:-}" == -- && "${4:-}" == /opt ]]
    printf '%s\n' "$2 $3 $4" >> "$FAKE_OPT_CHMOD_LOG"
    printf 'chmod\n' >> "$FAKE_EVENTS_FILE"
    if [[ "${FAKE_OPT_CHMOD_STATUS:-0}" != 0 ]]; then
      exit "$FAKE_OPT_CHMOD_STATUS"
    fi
    if [[ "${FAKE_OPT_CHMOD_NOOP:-0}" != 1 ]]; then
      IFS=' ' read -r uid gid _mode kind < <(tr ':' ' ' < "$FAKE_OPT_METADATA_FILE")
      printf '%s:%s:755:%s\n' "$uid" "$gid" "$kind" > "$FAKE_OPT_METADATA_FILE"
    fi
    ;;
  *)
    exec "$@"
    ;;
esac
""")
        self._executable("apt-get", """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$@" > "$FAKE_APT_ARGS_FILE"
printf '%s\\n' "${FAKE_APT_OUTPUT:-apt mock succeeded}"
printf 'apt\\n' >> "$FAKE_EVENTS_FILE"
exit "${FAKE_APT_EXIT_STATUS:-0}"
""")

    def _executable(self, name: str, content: str) -> None:
        path = self.bin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _run(self, phase: str, *, status: int = 0, output: str = "",
             opt_metadata: str | None = None, chmod_status: int = 0,
             chmod_noop: bool = False,
             runner_environment: str = "github-hosted"):
        if opt_metadata is not None:
            self.opt_metadata.write_text(opt_metadata + "\n", encoding="ascii")
        environment = os.environ.copy()
        environment.update({
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "RUNNER_TEMP": str(self.root),
            "RUNNER_ENVIRONMENT": runner_environment,
            "FAKE_APT_ARGS_FILE": str(self.args_file),
            "FAKE_APT_EXIT_STATUS": str(status),
            "FAKE_APT_OUTPUT": output or "apt mock succeeded",
            "FAKE_OPT_METADATA_FILE": str(self.opt_metadata),
            "FAKE_OPT_CHMOD_LOG": str(self.opt_chmod_log),
            "FAKE_OPT_CHMOD_STATUS": str(chmod_status),
            "FAKE_OPT_CHMOD_NOOP": "1" if chmod_noop else "0",
            "FAKE_EVENTS_FILE": str(self.events),
        })
        return subprocess.run(
            ["bash", str(SCRIPT), phase], env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=15, check=False,
        )

    def test_repairs_only_opt_group_and_world_write_before_package_setup(self):
        result = self._run("update")
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        self.assertEqual(self.opt_chmod_log.read_text(encoding="ascii"), "go-w -- /opt\n")
        self.assertEqual(self.opt_metadata.read_text(encoding="ascii"), "0:0:755:directory\n")
        self.assertEqual(self.events.read_text(encoding="ascii").splitlines(), ["chmod", "apt"])

    def test_runner_ancestry_preparation_is_idempotent(self):
        first = self._run("update")
        second = self._run("install")
        self.assertEqual(first.returncode, 0, first.stderr.decode("utf-8", "replace"))
        self.assertEqual(second.returncode, 0, second.stderr.decode("utf-8", "replace"))
        self.assertEqual(self.opt_chmod_log.read_text(encoding="ascii"), "go-w -- /opt\n")
        self.assertEqual(self.events.read_text(encoding="ascii").splitlines(),
                         ["chmod", "apt", "apt"])

    def test_unsafe_opt_identity_and_failed_or_unverified_repair_fail_before_apt(self):
        for metadata in ("1000:0:777:directory", "0:0:777:symbolic link"):
            with self.subTest(metadata=metadata):
                result = self._run("update", opt_metadata=metadata)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"reason=unsafe_opt_metadata", result.stderr)
                self.assertFalse(self.args_file.exists())
                self.assertFalse(self.opt_chmod_log.exists())

        failed = self._run("update", opt_metadata="0:0:777:directory", chmod_status=1)
        self.assertEqual(failed.returncode, 2)
        self.assertIn(b"reason=opt_permissions_not_repaired", failed.stderr)
        self.assertFalse(self.args_file.exists())

        unverified = self._run(
            "update", opt_metadata="0:0:777:directory", chmod_noop=True)
        self.assertEqual(unverified.returncode, 2)
        self.assertIn(b"reason=unsafe_opt_metadata_after_repair", unverified.stderr)
        self.assertFalse(self.args_file.exists())

        chmod_before_self_hosted = self.opt_chmod_log.read_bytes()
        self_hosted = self._run(
            "update", opt_metadata="0:0:777:directory",
            runner_environment="self-hosted")
        self.assertEqual(self_hosted.returncode, 2)
        self.assertIn(b"reason=unsafe_opt_requires_disposable_runner", self_hosted.stderr)
        self.assertEqual(self.opt_chmod_log.read_bytes(), chmod_before_self_hosted)
        self.assertFalse(self.args_file.exists())

    def test_update_uses_bounded_acquisition_and_lock_options(self):
        result = self._run("update")
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        args = self.args_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("Acquire::Retries=1", args)
        self.assertIn("Acquire::http::Timeout=30", args)
        self.assertIn("Acquire::https::Timeout=30", args)
        self.assertIn("DPkg::Lock::Timeout=30", args)
        self.assertEqual(args[-1], "update")
        self.assertIn(b"HOST_APT_SETUP_PASS phase=update", result.stdout)
        self.assertIn(b"timeout_seconds=180", result.stdout)

    def test_install_failure_reports_phase_exit_and_sanitized_bounded_tail(self):
        lines = "".join(f"repository diagnostic line {i:04d} padded text\n" for i in range(500))
        lines += ("Failed to fetch https://apt-user:private-password@mirror.example/pkg.deb "
                  "token=private-token\n")
        result = self._run("install", status=100, output=lines)
        self.assertEqual(result.returncode, 100)
        diagnostic = result.stderr.split(b"HOST_APT_SETUP_DIAGNOSTICS_BEGIN\n", 1)[1]
        diagnostic = b"HOST_APT_SETUP_DIAGNOSTICS_BEGIN\n" + diagnostic.split(
            b"HOST_APT_SETUP_DIAGNOSTICS_END\n", 1)[0] + b"HOST_APT_SETUP_DIAGNOSTICS_END\n"
        self.assertLessEqual(len(diagnostic), 8192)
        text = result.stderr.decode("utf-8", "replace")
        self.assertIn("phase=install", text)
        self.assertIn("exit_status=100", text)
        self.assertIn("classification=network-acquisition", text)
        self.assertIn("duration_seconds=", text)
        self.assertIn("[REDACTED]@mirror.example", text)
        self.assertIn("token=[REDACTED]", text)
        self.assertNotIn("private-password", text)
        self.assertNotIn("private-token", text)
        args = self.args_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("virtiofsd", args)
        self.assertEqual(args[-1], "ncurses-bin")
        self.assertIn("python3-pexpect", args)
        self.assertIn("qemu-system-x86", args)
        self.assertIn("--no-install-recommends", args)
        self.assertIn("--no-upgrade", args)
        self.assertIn("--no-remove", args)

    def test_sanitizes_bearer_and_url_credentials_before_truncating_records(self):
        prefix = "x" * 8170
        output = (prefix + " https://apt-user:boundary-secret@mirror.example/pkg.deb\n"
                  "Authorization: Bearer private-bearer-secret\n")
        result = self._run("install", status=100, output=output)
        text = result.stderr.decode("utf-8", "replace")
        self.assertNotIn("boundary-secret", text)
        self.assertNotIn("private-bearer-secret", text)
        self.assertIn("Authorization: [REDACTED]", text)
        self.assertIn("[REDACTED]@mirror.example", text)
        diagnostic = result.stderr.split(b"HOST_APT_SETUP_DIAGNOSTICS_BEGIN\n", 1)[1]
        diagnostic = b"HOST_APT_SETUP_DIAGNOSTICS_BEGIN\n" + diagnostic.split(
            b"HOST_APT_SETUP_DIAGNOSTICS_END\n", 1)[0] + b"HOST_APT_SETUP_DIAGNOSTICS_END\n"
        self.assertLessEqual(len(diagnostic), 8192)

    def test_applies_diagnostic_cap_after_expanding_redactions(self):
        output = "token=x " * 6000
        result = self._run("install", status=100, output=output)
        diagnostic = result.stderr.split(b"HOST_APT_SETUP_DIAGNOSTICS_BEGIN\n", 1)[1]
        diagnostic = b"HOST_APT_SETUP_DIAGNOSTICS_BEGIN\n" + diagnostic.split(
            b"HOST_APT_SETUP_DIAGNOSTICS_END\n", 1)[0] + b"HOST_APT_SETUP_DIAGNOSTICS_END\n"
        self.assertLessEqual(len(diagnostic), 8192)
        self.assertNotIn(b"token=x", diagnostic)
        self.assertIn(b"token=[REDACTED]", diagnostic)

    def test_lock_and_timeout_failures_are_classified_without_retrying_whole_phase(self):
        locked = self._run("update", status=100,
                           output="Could not get lock /var/lib/apt/lists/lock")
        self.assertEqual(locked.returncode, 100)
        self.assertIn(b"classification=package-manager-lock", locked.stderr)

        timed_out = self._run("install", status=124, output="APT command interrupted")
        self.assertEqual(timed_out.returncode, 124)
        self.assertIn(b"classification=timeout", timed_out.stderr)

    def test_both_workflow_jobs_have_separately_bounded_update_and_install_steps(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        transient = workflow.split("  transient-qemu-integration:", 1)[1].split(
            "  # ── 5. Exploratory systemd namespace", 1)[0]
        production = workflow.split("  production-systemd-vm-acceptance:", 1)[1].split(
            "  # Actual workspace services", 1)[0]
        for job in (transient, production):
            self.assertIn("run: bash tests/ci-kvm-host-dependencies.sh update", job)
            self.assertIn("bash tests/ci-kvm-host-dependencies.sh install", job)
            self.assertIn("timeout-minutes: 4", job)
            self.assertIn("timeout-minutes: 10", job)
            self.assertLess(job.index("ci-kvm-host-dependencies.sh update"),
                            job.index("ci-kvm-host-dependencies.sh install"))
        self.assertIn("id: host_dependencies", production)
        self.assertIn("steps.host_dependencies.outcome == 'success'", production)
        self.assertNotIn("needs:", transient)
        self.assertNotIn("needs:", production)

    def test_unit_contract_bootstrap_uses_shared_opt_ancestry_preparation(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        unit_contract = workflow.split("  vm-unit-contract:", 1)[1].split(
            "  # ── 4.", 1)[0]
        self.assertIn("bash tests/ci-kvm-host-dependencies.sh update", unit_contract)
        self.assertLess(
            unit_contract.index("ci-kvm-host-dependencies.sh update"),
            unit_contract.index("--bootstrap-profile-control"))

    def test_unit_contract_fetches_history_and_isolates_bootstrap_from_fixtures(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        unit_contract = workflow.split("  vm-unit-contract:", 1)[1].split(
            "  # ── 4.", 1)[0]
        self.assertIn("fetch-depth: 0", unit_contract)
        self.assertIn("LM_DEFER_PRIVILEGED_SCANNER_INSTALL: '1'", unit_contract)
        self.assertLess(
            unit_contract.index("scripts/validate python-tests"),
            unit_contract.index("--bootstrap-profile-control"))
        self.assertLess(
            unit_contract.index("--bootstrap-profile-control"),
            unit_contract.index("ProcessScanTests -v"))

    def test_python_validation_runs_every_suite_and_scopes_scanner_deferral(self):
        fake_python = self.bin / "fake-python"
        run_log = self.root / "python-test-runs"
        fake_python.write_text("""#!/usr/bin/env bash
set -u
printf '%s|%s\\n' "$1" "${LM_DEFER_PRIVILEGED_SCANNER_INSTALL:-unset}" >> "$FAKE_TEST_RUN_LOG"
if [[ "$1" == */ci-kvm-host-dependencies.test.py ]]; then
  exit 7
fi
exit 0
""", encoding="utf-8")
        fake_python.chmod(0o755)
        environment = os.environ.copy()
        environment.update({
            "PYTHON": str(fake_python),
            "FAKE_TEST_RUN_LOG": str(run_log),
            "LM_DEFER_PRIVILEGED_SCANNER_INSTALL": "1",
        })
        validate = subprocess.run(
            [str(ROOT / "scripts/validate"), "python-tests"], env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        self.assertEqual(validate.returncode, 1)
        self.assertIn(b"tests/ci-kvm-host-dependencies.test.py (exit 7)", validate.stderr)
        self.assertIn(b"1 Python suite(s) failed", validate.stderr)
        runs = run_log.read_text(encoding="utf-8").splitlines()
        expected = sorted(ROOT.glob("tests/*.test.py"))
        self.assertEqual([line.split("|", 1)[0] for line in runs],
                         [str(path) for path in expected])
        self.assertEqual(
            [line.split("|", 1)[1] for line in runs],
            ["1" if path.name == "vm-parent-safety-gate.test.py" else "unset"
             for path in expected])

    def test_native_sudo_policy_checks_stay_in_the_python_and_consuming_profile_lanes(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        profile = workflow.split("  vm-profile-integration:", 1)[1].split(
            "  # ── 8.", 1)[0]
        control_tests = (ROOT / "tests/vm-profile-control.test.py").read_text(encoding="utf-8")
        profile_source = (ROOT / "tests/ci-kvm-profile.py").read_text(encoding="utf-8")
        self.assertNotIn("profile-sudo-policy", workflow)
        self.assertIn("scripts/validate python-tests", workflow)
        self.assertIn("test_operation_scoped_sudoers_rules_parse_with_native_visudo",
                      control_tests)
        self.assertIn("run: python3 tests/ci-kvm-profile.py", profile)
        qualification_source = profile_source[
            profile_source.index("def qualification(*,"):
            profile_source.index("def _enrolled_qualification_mode(")]
        self.assertIn("run_public_cli_approved", qualification_source)
        self.assertIn('["bootstrap"]', qualification_source)
        self.assertIn("qualify_public_profile_control_teardown", profile_source)
        self.assertIn("verify_restricted_interactive_authorization", profile_source)
        self.assertIn('"vm", "profile", "up"', profile_source)
        self.assertNotIn("LM_VM_PROFILE_CI_SIGNING_PRIVATE_KEY", profile)
        self.assertNotIn("LM_VM_PROFILE_CI_TRUST_PUBLIC_KEY", profile)
        self.assertNotIn("LM_VM_PROFILE_CI_TRUST_FINGERPRINT", profile)


if __name__ == "__main__":
    unittest.main()
