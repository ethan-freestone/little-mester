#!/usr/bin/env python3
"""Offline regression for the hosted KVM boot-stage SSH call contract."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/ci-kvm-stage.sh"
HELPER = ROOT / "tests/ci-kvm-ssh.sh"


class HostedKvmSshCallTests(unittest.TestCase):
    def test_restricted_reboot_failure_reports_only_a_bounded_sanitized_ssh_tail(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "last bounded restricted-reboot SSH output (sanitized)", source)
        self.assertIn(
            'tail -n 12 "$active_readiness_file" \\\n'
            '        | python3 -I "$reporting_helper" sanitize 8192 >&2 || true',
            source)

    def test_boot_stage_sources_and_calls_the_guarded_ssh_helper(self):
        source = SCRIPT.read_text(encoding="utf-8")
        helper_source = source.index('source "$(dirname -- "$process_signal_helper")/ci-kvm-ssh.sh"')
        boot_call = source.index("guest_boot_id=\"$(ssh_guest '")
        self.assertLess(helper_source, boot_call)

        with tempfile.TemporaryDirectory(prefix="ci-kvm-ssh-call-") as directory:
            bounded_output = pathlib.Path(directory) / "bounded-output"
            failed_output = pathlib.Path(directory) / "failed-output"
            failed_status_file = pathlib.Path(directory) / "failed-status"
            transport_output = pathlib.Path(directory) / "transport-output"
            transport_status_file = pathlib.Path(directory) / "transport-status"
            bounded_argv = pathlib.Path(directory) / "bounded-ssh-argv"
            guard_log = pathlib.Path(directory) / "guards"
            fake_bin = pathlib.Path(directory) / "bin"
            fake_bin.mkdir()
            fake_ssh = fake_bin / "ssh"
            fake_ssh.write_text(
                "#!/bin/sh\nif [ -n \"${BOUNDED_SSH_ARGV:-}\" ]; then "
                "printf '%s\\n' \"$@\" > \"$BOUNDED_SSH_ARGV\"; fi\n"
                "printf '%s\\n' \"${FAKE_SSH_STDERR:-Authorization: controlled-secret}\" >&2\n"
                "if [ \"${FAKE_SSH_STDOUT:-yes}\" = yes ]; then "
                "printf '%s\\n' CONTROLLED_SSH_OUTPUT "
                "KVM_PERSISTENCE_CREATE_AUTHENTICATED KVM_PERSISTENCE_CREATE=PASS; fi\n"
                "exit \"${FAKE_SSH_STATUS:-0}\"\n"
            )
            fake_ssh.chmod(0o755)
            script = f'''set -euo pipefail
source {HELPER!s}
repo_root={str(ROOT)!r}
qemu_deadline=$((SECONDS + 40))
stage_remaining() {{ printf '12\\n'; }}
qemu_identity_matches() {{ printf 'qemu\\n' >> {str(guard_log)!r}; }}
verify_overlay_identity() {{ printf 'overlay\\n' >> {str(guard_log)!r}; }}
fail() {{ printf 'unexpected fail: %s\\n' "$1" >&2; return 99; }}
ssh_args=(-F /dev/null -T -i /tmp/pinned-key -p 42319
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/pinned-known-hosts
  -o GlobalKnownHostsFile=/dev/null)
PATH={str(fake_bin)!r}:$PATH ssh_guest 'cat /proc/sys/kernel/random/boot_id'
 : > {str(guard_log)!r}
export BOUNDED_SSH_ARGV={str(bounded_argv)!r}
PATH={str(fake_bin)!r}:$PATH ssh_guest 'bounded persistence proof' 12 {str(bounded_output)!r}
export FAKE_SSH_STATUS=23
if PATH={str(fake_bin)!r}:$PATH ssh_guest 'bounded persistence proof' 12 {str(failed_output)!r}; then
  failed_status=0
else
  failed_status=$?
fi
printf '%s\\n' "$failed_status" > {str(failed_status_file)!r}
unset BOUNDED_SSH_ARGV
export FAKE_SSH_STATUS=255
export FAKE_SSH_STDERR='ssh: connect to host 127.0.0.1 port 42319: Connection refused'
export FAKE_SSH_STDOUT=no
if PATH={str(fake_bin)!r}:$PATH ssh_guest 'restricted reboot readiness' 12 {str(transport_output)!r}; then
  transport_status=0
else
  transport_status=$?
fi
printf '%s\\n' "$transport_status" > {str(transport_status_file)!r}
'''
            result = subprocess.run(
                ["bash", "-c", script], cwd=ROOT, capture_output=True,
                text=True, timeout=5, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("CONTROLLED_SSH_OUTPUT", result.stdout)
            self.assertEqual(guard_log.read_text().splitlines(),
                             ["qemu", "overlay", "qemu", "overlay",
                              "qemu", "overlay"])
            protocol_output = bounded_output.read_text().splitlines()
            self.assertEqual(protocol_output, [
                "CONTROLLED_SSH_OUTPUT", "KVM_PERSISTENCE_CREATE_AUTHENTICATED",
                "KVM_PERSISTENCE_CREATE=PASS",
            ])
            self.assertNotIn("KVM_PERSISTENCE_CREATE_AUTHENTICATED", result.stdout)
            self.assertNotIn("controlled-secret",
                             result.stdout + result.stderr + bounded_output.read_text())
            classification = subprocess.run(
                [sys.executable, str(ROOT / "tests/ci-kvm-readiness.py"), "--exit-status", "0",
                 "--input", str(bounded_output)],
                text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(classification.returncode, 0, classification.stderr)
            self.assertEqual(classification.stdout.strip(), "persistence-create-pass")
            self.assertEqual(failed_status_file.read_text().strip(), "23")
            failed_classification = subprocess.run(
                [sys.executable, str(ROOT / "tests/ci-kvm-readiness.py"), "--exit-status", "23",
                 "--input", str(failed_output)],
                text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(failed_classification.returncode, 0, failed_classification.stderr)
            self.assertEqual(failed_classification.stdout.strip(),
                             "persistence-create-command-failed")
            self.assertEqual(transport_status_file.read_text().strip(), "255")
            self.assertIn("Connection refused", transport_output.read_text())
            transport_classification = subprocess.run(
                [sys.executable, str(ROOT / "tests/ci-kvm-readiness.py"), "--exit-status", "255",
                 "--input", str(transport_output)],
                text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(transport_classification.returncode, 0,
                             transport_classification.stderr)
            self.assertEqual(transport_classification.stdout.strip(), "transport-or-forwarding")
            self.assertNotIn("controlled-secret",
                             transport_output.read_text() + result.stdout + result.stderr)
            self.assertEqual(
                bounded_argv.read_text().splitlines(),
                ["-F", "/dev/null", "-T", "-i", "/tmp/pinned-key", "-p", "42319",
                 "-o", "StrictHostKeyChecking=yes", "-o",
                 "UserKnownHostsFile=/tmp/pinned-known-hosts", "-o",
                 "GlobalKnownHostsFile=/dev/null", "bounded persistence proof"],
            )


if __name__ == "__main__":
    unittest.main()
