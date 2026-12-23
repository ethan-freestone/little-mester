#!/usr/bin/env python3
"""Map bounded SSH readiness output to fixed, non-sensitive classifications."""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys


MAX_BYTES = 8192
MAX_REBOOT_SERIAL_WINDOW = 256 * 1024
MAX_REBOOT_SERIAL_RECORD = 2048
REBOOT_OBSERVER_SETUP_STATES = frozenset((
    "ready", "daemon-reload-failed", "enable-failed", "not-observed", "unavailable"))
REBOOT_SETUP_RECORD = re.compile(
    rb"^.*(KVM_GUEST_REBOOT_OBSERVER_SETUP status="
    rb"(ready|daemon-reload-failed|enable-failed))\s*$")
REBOOT_SAMPLE_RECORD = re.compile(
    rb"^.*(KVM_GUEST_REBOOT_SAMPLE sample=(early|middle|late) "
    rb"ipv4_address=(present|missing|unavailable) "
    rb"ipv4_default_route=(present|missing|unavailable) "
    rb"networkd=(active|inactive|failed|activating|deactivating|unknown) "
    rb"networkd_wait_online=(active|inactive|failed|activating|deactivating|unknown) "
    rb"cloud_init_network=(active|inactive|failed|activating|deactivating|unknown) "
    rb"user_sessions=(active|inactive|failed|activating|deactivating|unknown) "
    rb"nologin_file=(present|absent) "
    rb"ssh_service=(active|inactive|failed|activating|deactivating|unknown) "
    rb"ssh_socket=(active|inactive|failed|activating|deactivating|unknown) "
    rb"ssh_listener=(present|missing|unavailable))\s*$")


def classify(exit_status: int, output: bytes) -> str:
    text = output[:MAX_BYTES].decode("utf-8", errors="replace").lower()
    if "[bounded-log: output truncated]" in text:
        return "diagnostic-overflow"
    checks = (
        "ssh-service-inactive",
        "guest-boot-id-unavailable",
        "guest-boot-id-invalid",
        "guest-boot-id-unchanged",
        "cloud-init-not-ready",
        "cloud-init-error",
        "opencode-binary-missing",
        "ipv4-address-missing",
    )
    persistence_checks = (
        "identity-mismatch",
        "home-mismatch",
        "working-directory-mismatch",
        "parent-path-noncanonical",
        "parent-owner-or-mode",
        "parent-inaccessible",
        "fixture-path-preoccupied",
        "create-failed",
        "filesystem-flush-failed",
        "fixture-path-noncanonical",
        "fixture-symlink",
        "fixture-missing",
        "fixture-not-regular",
        "fixture-owner-mismatch",
        "fixture-mode-mismatch",
        "fixture-inaccessible",
        "fixture-unreadable",
        "fixture-content-mismatch",
        "mount-identity-unavailable",
        "fixture-not-on-root-filesystem",
        "mount-identity-changed",
    )
    if "kvm_persistence_create_authenticated" in text:
        if exit_status == 124:
            return "persistence-create-timeout"
        if exit_status == 255:
            return "persistence-create-session-lost"
        for check in persistence_checks:
            if f"kvm_persistence_check={check}" in text:
                return f"persistence-{check}"
        if "kvm_persistence_create=pass" in text and exit_status == 0:
            return "persistence-create-pass"
        return "persistence-create-command-failed"
    if "kvm_persistence_flush_authenticated" in text:
        if exit_status == 124:
            return "persistence-flush-timeout"
        if exit_status == 255:
            return "persistence-flush-session-lost"
        for check in persistence_checks:
            if f"kvm_persistence_check={check}" in text:
                return f"persistence-{check}"
        if "kvm_persistence_flush=pass" in text and exit_status == 0:
            return "persistence-flush-pass"
        return "persistence-flush-command-failed"
    if "kvm_persistence_remote_authenticated" in text:
        if exit_status == 124:
            return "persistence-check-timeout"
        if exit_status == 255:
            return "persistence-check-session-lost"
        for check in persistence_checks:
            if f"kvm_persistence_check={check}" in text:
                return f"persistence-{check}"
        content_hash = re.search(r"kvm_persistence_content_sha256=([0-9a-f]{64})", text)
        mount_hash = re.search(r"kvm_persistence_mount_sha256=([0-9a-f]{64})", text)
        if ("kvm_persistence_check=pass" in text and content_hash and mount_hash
                and exit_status == 0):
            return "persistence-pass"
        return "persistence-check-command-failed"
    if "kvm_restart_remote_authenticated" in text:
        if exit_status == 124:
            return "remote-readiness-timeout"
        if exit_status == 255:
            return "remote-readiness-session-lost"
        for check in checks:
            if f"kvm_restart_remote_check={check}" in text:
                return f"remote-{check}"
        if "kvm_restart_remote_ready" in text and exit_status == 0:
            return "ready"
        return "remote-command-failed"
    if exit_status == 124:
        return "attempt-timeout"
    if exit_status == 255:
        if re.search(r"remote host identification has changed|host key verification failed", text):
            return "host-key-verification"
        if re.search(r"permission denied|no mutual signature|no matching .* found", text):
            return "authentication-or-ssh-negotiation"
        if re.search(r"connection refused|connection reset|timed out|no route to host|kex_exchange_identification", text):
            return "transport-or-forwarding"
        return "ssh-client-failure"
    return "unexpected-ssh-exit"


def classify_forward_listener(exit_status: int, output: bytes, *,
                              qemu_pid: int, port: int) -> str:
    """Classify an observed listening socket without probing or echoing it."""
    if (type(qemu_pid) is not int or qemu_pid <= 0
            or qemu_pid > 2147483647
            or type(port) is not int or not 1 <= port <= 65535):
        return "forward-diagnostic-invalid"
    if exit_status != 0:
        return "forward-diagnostic-unavailable"
    if len(output) > MAX_BYTES:
        return "forward-diagnostic-overflow"
    try:
        text = output.decode("utf-8")
    except UnicodeError:
        return "forward-diagnostic-invalid"

    matching_listener = False
    matching_loopback = False
    wrong_address_listener = False
    observed_owner = False
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "LISTEN":
            continue
        local_address, separator, local_port = fields[3].rpartition(":")
        if not separator:
            continue
        if local_port != str(port):
            continue
        matching_listener = True
        if local_address != "127.0.0.1":
            wrong_address_listener = True
            continue
        matching_loopback = True

        expected_pid = str(qemu_pid)
        pids = re.findall(r"(?<![A-Za-z0-9_])pid=([0-9]{1,10})(?![0-9])", line)
        valid_pids = [value for value in pids
                      if value != "0" and not value.startswith("0")
                      and (len(value) < 10 or value <= "2147483647")]
        if expected_pid in valid_pids:
            observed_owner = True
        elif valid_pids:
            return "forward-present-other-owner"

    if observed_owner:
        return "forward-present-owned"
    if matching_loopback:
        return "forward-present-owner-unknown"
    if wrong_address_listener:
        return "forward-present-wrong-address"
    if matching_listener:
        return "forward-present-owner-unknown"
    return "forward-absent"


def _bounded_tail(path: pathlib.Path) -> bytes:
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        stream.seek(max(0, size - MAX_REBOOT_SERIAL_WINDOW))
        return stream.read(MAX_REBOOT_SERIAL_WINDOW)


def capture_reboot_observer_setup(path: pathlib.Path) -> str:
    """Read only a fixed serial tail and return the last fixed setup enum."""
    try:
        data = _bounded_tail(path)
    except (OSError, ValueError):
        return "unavailable"
    status = "not-observed"
    for line in data.splitlines():
        if len(line) > MAX_REBOOT_SERIAL_RECORD:
            continue
        match = REBOOT_SETUP_RECORD.fullmatch(line)
        if match is not None:
            status = match.group(2).decode("ascii")
    return status


def report_reboot_observer(path: pathlib.Path, offset: str | None,
                           setup_status: str) -> list[str]:
    """Emit only fixed reboot observer enums from a bounded restart serial window."""
    if setup_status not in REBOOT_OBSERVER_SETUP_STATES:
        setup_status = "not-observed"
    lines = [f"KVM_GUEST_REBOOT_OBSERVER_SETUP status={setup_status}"]
    if offset is None:
        lines.append("KVM_GUEST_REBOOT_SAMPLE state=not-started")
        return lines
    if (not offset or len(offset) > 18 or not offset.isascii()
            or not offset.isdecimal()):
        lines.append("KVM_GUEST_REBOOT_SAMPLE state=unavailable")
        return lines
    start = int(offset)
    try:
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if start > size:
                lines.append("KVM_GUEST_REBOOT_SAMPLE state=unavailable")
                return lines
            if size - start > MAX_REBOOT_SERIAL_WINDOW:
                lines.append("KVM_GUEST_REBOOT_SAMPLE state=overflow")
                return lines
            stream.seek(start)
            data = stream.read(MAX_REBOOT_SERIAL_WINDOW + 1)
    except (OSError, ValueError):
        lines.append("KVM_GUEST_REBOOT_SAMPLE state=unavailable")
        return lines
    if len(data) > MAX_REBOOT_SERIAL_WINDOW:
        lines.append("KVM_GUEST_REBOOT_SAMPLE state=overflow")
        return lines

    samples: list[bytes] = []
    for record in data.splitlines():
        if len(record) > MAX_REBOOT_SERIAL_RECORD:
            lines.append("KVM_GUEST_REBOOT_SAMPLE state=overflow")
            return lines
        match = REBOOT_SAMPLE_RECORD.fullmatch(record)
        if match is not None:
            samples.append(match.group(1))
    if not samples:
        lines.append("KVM_GUEST_REBOOT_SAMPLE state=no-samples")
        return lines
    lines.extend(sample.decode("ascii") for sample in samples[-3:])
    if len(samples) < 3:
        lines.append(f"KVM_GUEST_REBOOT_SAMPLE state=partial count={len(samples)}")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exit-status", type=int)
    parser.add_argument("--input", type=pathlib.Path)
    parser.add_argument("--classify-forward-listener", action="store_true")
    parser.add_argument("--qemu-pid", type=int)
    parser.add_argument("--port", type=int)
    parser.add_argument("--capture-reboot-observer-setup", action="store_true")
    parser.add_argument("--report-reboot-observer", action="store_true")
    parser.add_argument("--offset")
    parser.add_argument("--setup-status", default="not-observed")
    args = parser.parse_args()
    if args.classify_forward_listener:
        output = sys.stdin.buffer.read(MAX_BYTES + 1)
        print(classify_forward_listener(
            0 if args.exit_status is None else args.exit_status, output,
            qemu_pid=args.qemu_pid, port=args.port))
        return 0
    if args.capture_reboot_observer_setup:
        if args.input is None:
            parser.error("--input is required to capture reboot observer setup")
        print(capture_reboot_observer_setup(args.input))
        return 0
    if args.report_reboot_observer:
        if args.input is None:
            parser.error("--input is required to report reboot observer evidence")
        print("\n".join(report_reboot_observer(args.input, args.offset, args.setup_status)))
        return 0
    if args.exit_status is None or args.input is None:
        parser.error("--exit-status and --input are required for SSH classification")
    try:
        with args.input.open("rb") as stream:
            output = stream.read(MAX_BYTES)
    except OSError:
        print("diagnostic-unavailable")
        return 0
    print(classify(args.exit_status, output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
