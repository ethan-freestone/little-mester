#!/usr/bin/env python3
"""Test the exact hosted-KVM command fragments and SSH readiness semantics."""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import json
import os
import pathlib
import pwd
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "tests/ci-kvm-contract.sh"
CLASSIFIER = ROOT / "tests/ci-kvm-readiness.py"
QEMU_BUILDER_PATH = ROOT / "lib/vm/parent-qemu.py"
_BUILDER_SPEC = importlib.util.spec_from_file_location("ci_parent_qemu_builder", QEMU_BUILDER_PATH)
QEMU_BUILDER = importlib.util.module_from_spec(_BUILDER_SPEC)
_BUILDER_SPEC.loader.exec_module(QEMU_BUILDER)
EGRESS_PROBE_PATH = ROOT / "tests/ci-kvm-egress-probe.py"
_EGRESS_SPEC = importlib.util.spec_from_file_location("ci_kvm_egress_probe", EGRESS_PROBE_PATH)
EGRESS_PROBE = importlib.util.module_from_spec(_EGRESS_SPEC)
_EGRESS_SPEC.loader.exec_module(EGRESS_PROBE)


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


class FakeIpRouteRunner:
    """Model only the disposable guest's route table; never execute host ip."""

    def __init__(self, *, fail_add: str | None = None,
                 fail_lookup: str | None = None, fail_delete: str | None = None,
                 default_route: bool = False,
                 slirp_routes: str = (
                     "10.0.2.0/24 dev ens3 proto kernel scope link src 10.0.2.15\n")):
        self.routes: dict[str, tuple[str, str]] = {}
        self.added: list[str] = []
        self.deleted: list[str] = []
        self.calls: list[list[str]] = []
        self.fail_add = fail_add
        self.fail_lookup = fail_lookup
        self.fail_delete = fail_delete
        self.default_route = default_route
        self.slirp_routes = slirp_routes

    @staticmethod
    def result(argv, *, stdout="", returncode=0):
        return subprocess.CompletedProcess(argv, returncode, stdout, "")

    def __call__(self, argv, **_kwargs):
        self.calls.append(argv)
        args = argv[1:]
        if args == ["-4", "route", "show", "default"]:
            return self.result(argv, stdout=(
                "default via 10.0.2.2 dev ens3\n" if self.default_route else ""))
        if args == ["-4", "-o", "route", "show"]:
            return self.result(argv, stdout=self.slirp_routes)
        if args == ["-4", "-o", "route", "get", "10.0.2.2"]:
            return self.result(
                argv, stdout="10.0.2.2 dev ens3 src 10.0.2.15 uid 0 cache\n")
        if len(args) == 6 and args[:4] == ["-4", "-o", "route", "show"] \
                and args[4] == "exact":
            address = args[5].removesuffix("/32")
            route = self.routes.get(address)
            if route is None:
                return self.result(argv)
            gateway, interface = route
            return self.result(
                argv, stdout=f"{address}/32 via {gateway} dev {interface}\n")
        if len(args) == 8 and args[:3] == ["-4", "route", "add"]:
            _version, _route, _verb, prefix, _via, gateway, _dev, interface = args
            address = prefix.removesuffix("/32")
            if address == self.fail_add:
                return self.result(argv, returncode=2)
            self.routes[address] = (gateway, interface)
            self.added.append(address)
            return self.result(argv)
        if len(args) == 8 and args[:3] == ["-4", "route", "del"]:
            _version, _route, _verb, prefix, _via, gateway, _dev, interface = args
            address = prefix.removesuffix("/32")
            if address == self.fail_delete:
                return self.result(argv, returncode=2)
            if self.routes.get(address) != (gateway, interface):
                return self.result(argv, returncode=2)
            del self.routes[address]
            self.deleted.append(address)
            return self.result(argv)
        if len(args) == 5 and args[:4] == ["-4", "-o", "route", "get"]:
            address = args[4]
            if address == self.fail_lookup:
                return self.result(argv, returncode=2)
            route = self.routes.get(address)
            if route is None:
                return self.result(argv, returncode=2)
            gateway, interface = route
            return self.result(
                argv, stdout=(f"{address} via {gateway} dev {interface} "
                              "src 10.0.2.15 uid 0 cache\n"))
        raise AssertionError(f"unexpected guest ip command: {argv!r}")


class HostedKvmCommandTests(unittest.TestCase):
    def test_slirp_link_requires_one_exact_connected_route(self):
        valid_route = "10.0.2.0/24 dev ens3 proto kernel scope link src 10.0.2.15\n"
        routes = FakeIpRouteRunner(slirp_routes=valid_route)
        self.assertEqual(EGRESS_PROBE._slirp_link(routes), ("ens3", "10.0.2.15"))
        self.assertEqual(
            [command[1:] for command in routes.calls],
            [["-4", "-o", "route", "show"],
             ["-4", "-o", "route", "get", "10.0.2.2"]])

        invalid_routes = {
            "missing scope": "10.0.2.0/24 dev ens3 proto kernel src 10.0.2.15\n",
            "wrong scope": "10.0.2.0/24 dev ens3 proto kernel scope global src 10.0.2.15\n",
            "duplicate candidates": valid_route + valid_route,
            "wrong route": "10.0.3.0/24 dev ens3 proto kernel scope link src 10.0.2.15\n",
            "wrong source": "10.0.2.0/24 dev ens3 proto kernel scope link src 192.0.2.15\n",
        }
        for label, output in invalid_routes.items():
            with self.subTest(route=label), self.assertRaises(EGRESS_PROBE.ProbeFailure):
                EGRESS_PROBE._slirp_link(FakeIpRouteRunner(slirp_routes=output))

    def test_egress_control_and_restricted_probe_use_validated_slirp_routes(self):
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        helper = (ROOT / "tests/ci-kvm-egress-probe.py").read_text()
        restricted_netdev = QEMU_BUILDER.build_user_netdev(
            ssh_port=2222, restricted=True)
        self.assertIn("/usr/local/libexec/lm-ci-kvm-egress-probe", stage)
        self.assertIn("--control", stage)
        self.assertIn("--restricted", stage)
        self.assertIn("sudo -n", stage)
        self.assertIn("provider-ips", stage)
        self.assertLess(stage.index("--control"), stage.index("stage_end boot"))
        self.assertLess(stage.index("run_persistence_proof post-reboot"),
                        stage.index("--restricted $restricted_probe_args"))
        self.assertNotIn("ip route add default", stage + helper)
        self.assertIn("restrict=on", restricted_netdev)
        self.assertNotIn(",net=", restricted_netdev)
        self.assertEqual(str(EGRESS_PROBE.SLIRP_GATEWAY), "10.0.2.2")

        # Initial mode must prove the endpoint before the route-based test.
        control_attempts = []

        class Connected:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        positive = Connected()

        def initial_connector(target, *, timeout):
            control_attempts.append((target, timeout))
            if target[0] == "1.1.1.1":
                raise OSError("synthetic unavailable endpoint")
            return positive

        self.assertEqual(EGRESS_PROBE.assert_initial_reachable(
            ["1.1.1.1", "8.8.8.8"], connector=initial_connector), "8.8.8.8")
        self.assertEqual(control_attempts, [
            (("1.1.1.1", 443), 2), (("8.8.8.8", 443), 2)])
        self.assertTrue(positive.closed)

        with self.assertRaisesRegex(EGRESS_PROBE.ProbeFailure, "initial TCP control"):
            EGRESS_PROBE.assert_initial_reachable(
                ["1.1.1.1"], connector=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                    OSError("synthetic initial failure")))

        routes = FakeIpRouteRunner()
        blocked_targets = []

        def blocked(target, *, timeout):
            blocked_targets.append((target, timeout))
            raise ConnectionRefusedError(errno.ECONNREFUSED, "synthetic slirp TCP reset")

        with mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0):
            self.assertIsNone(EGRESS_PROBE.assert_restricted_unreachable(
                ["1.1.1.1", "8.8.8.8"], control_ip="8.8.8.8",
                runner=routes, connector=blocked))
        self.assertEqual(blocked_targets, [
            (("8.8.8.8", 443), 2), (("1.1.1.1", 443), 2),
            (("10.0.2.100", 3128), 2)])
        self.assertEqual(routes.added, ["8.8.8.8", "1.1.1.1"])
        self.assertEqual(routes.deleted, ["1.1.1.1", "8.8.8.8"])
        self.assertFalse(routes.routes)
        route_adds = [command[1:] for command in routes.calls
                      if command[1:4] == ["-4", "route", "add"]]
        self.assertEqual(route_adds, [
            ["-4", "route", "add", "8.8.8.8/32", "via", "10.0.2.2", "dev", "ens3"],
            ["-4", "route", "add", "1.1.1.1/32", "via", "10.0.2.2", "dev", "ens3"],
        ])
        self.assertTrue(all(command[1:4] != ["-4", "route", "add"]
                            or command[4].endswith("/32") for command in routes.calls))
        self.assertTrue(any(command[1:] == [
            "-4", "-o", "route", "get", "8.8.8.8"] for command in routes.calls))
        self.assertTrue(any(command[1:] == [
            "-4", "-o", "route", "get", "10.0.2.2"] for command in routes.calls))

        expected_lookup = (
            "8.8.8.8 via 10.0.2.2 dev ens3 src 10.0.2.15 uid 0 cache\n")
        EGRESS_PROBE._assert_lookup(
            expected_lookup, "8.8.8.8", interface="ens3", source="10.0.2.15",
            gateway="10.0.2.2")
        for invalid_lookup in (
                "8.8.8.8 via 10.0.2.9 dev ens3 src 10.0.2.15 uid 0 cache\n",
                "8.8.8.8 via 10.0.2.2 dev ens4 src 10.0.2.15 uid 0 cache\n",
                "8.8.8.8 via 10.0.2.2 dev ens3 src 10.0.2.16 uid 0 cache\n",
                expected_lookup + "8.8.8.8 via 10.0.2.9 dev ens3 src 10.0.2.15 cache\n",
                "8.8.8.8 via 10.0.2.2 via 10.0.2.9 dev ens3 src 10.0.2.15 cache\n"):
            with self.subTest(invalid_lookup=invalid_lookup), \
                 self.assertRaises(EGRESS_PROBE.ProbeFailure):
                EGRESS_PROBE._assert_lookup(
                    invalid_lookup, "8.8.8.8", interface="ens3", source="10.0.2.15",
                    gateway="10.0.2.2")

        preexisting_default = FakeIpRouteRunner(default_route=True)
        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaises(EGRESS_PROBE.ProbeFailure)):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8",
                runner=preexisting_default, connector=blocked)
        self.assertFalse(preexisting_default.added)

        default_appeared = FakeIpRouteRunner()

        def introduce_default(target, *, timeout):
            default_appeared.default_route = True
            raise ConnectionRefusedError(errno.ECONNREFUSED, "synthetic slirp TCP reset")

        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaisesRegex(EGRESS_PROBE.ProbeFailure, "cleanup")):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8",
                runner=default_appeared, connector=introduce_default)
        self.assertFalse(default_appeared.routes)

        # Only the source-supported SYN reset is evidence of the restricted
        # filter. Local socket/resource/config failures and other network
        # errors are inconclusive, but must still clean every added /32.
        inconclusive_errnos = (
            errno.EMFILE, errno.ENOMEM, errno.EADDRNOTAVAIL, errno.EACCES,
            errno.ETIMEDOUT, errno.ECONNRESET, errno.EHOSTUNREACH,
            errno.ENETUNREACH,
        )
        for error_number in inconclusive_errnos:
            failed_routes = FakeIpRouteRunner()

            def local_or_other_error(_target, *, timeout, number=error_number):
                raise OSError(number, "synthetic non-filter socket failure")

            with self.subTest(connect_errno=error_number), \
                 mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0), \
                 self.assertRaisesRegex(EGRESS_PROBE.ProbeFailure, "not established"):
                EGRESS_PROBE.assert_restricted_unreachable(
                    ["8.8.8.8"], control_ip="8.8.8.8", runner=failed_routes,
                    connector=local_or_other_error)
            self.assertFalse(failed_routes.routes)
            self.assertEqual(failed_routes.deleted, ["8.8.8.8"])

        timeout_routes = FakeIpRouteRunner()

        def timed_out(_target, *, timeout):
            raise socket.timeout("synthetic connect timeout")

        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaisesRegex(EGRESS_PROBE.ProbeFailure, "not established")):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8", runner=timeout_routes,
                connector=timed_out)
        self.assertFalse(timeout_routes.routes)
        self.assertEqual(timeout_routes.deleted, ["8.8.8.8"])

        # Setup and lookup failures are not interpreted as an egress denial,
        # and every route already added by the test is still removed.
        for failure in (FakeIpRouteRunner(fail_add="1.1.1.1"),
                        FakeIpRouteRunner(fail_lookup="8.8.8.8")):
            with self.subTest(route_failure=failure.fail_add or failure.fail_lookup), \
                 mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0), \
                 self.assertRaises(EGRESS_PROBE.ProbeFailure):
                EGRESS_PROBE.assert_restricted_unreachable(
                    ["8.8.8.8", "1.1.1.1"], control_ip="8.8.8.8",
                    runner=failure, connector=blocked)
            self.assertFalse(failure.routes)
            self.assertEqual(failure.deleted, list(reversed(failure.added)))

        class RaisingRouteSetup(FakeIpRouteRunner):
            def __call__(self, argv, **kwargs):
                if argv[1:4] == ["-4", "route", "add"] \
                        and argv[4] == "1.1.1.1/32":
                    raise RuntimeError("synthetic route setup interruption")
                return super().__call__(argv, **kwargs)

        raising_setup = RaisingRouteSetup()
        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaisesRegex(RuntimeError, "route setup")):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8", "1.1.1.1"], control_ip="8.8.8.8",
                runner=raising_setup, connector=blocked)
        self.assertFalse(raising_setup.routes)
        self.assertEqual(raising_setup.deleted, ["8.8.8.8"])

        cleanup_failure = FakeIpRouteRunner(fail_delete="8.8.8.8")
        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaisesRegex(EGRESS_PROBE.ProbeFailure, "cleanup")):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8",
                runner=cleanup_failure, connector=blocked)

        interrupted = FakeIpRouteRunner()
        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaises(KeyboardInterrupt)):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8", runner=interrupted,
                connector=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                    KeyboardInterrupt()))
        self.assertFalse(interrupted.routes)
        self.assertEqual(interrupted.deleted, ["8.8.8.8"])

        term_interrupted = FakeIpRouteRunner()
        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaises(EGRESS_PROBE.ProbeCancelled)):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8", runner=term_interrupted,
                connector=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                    EGRESS_PROBE.ProbeCancelled()))
        self.assertFalse(term_interrupted.routes)
        self.assertEqual(term_interrupted.deleted, ["8.8.8.8"])

        successful = Connected()
        successful_routes = FakeIpRouteRunner()

        def unexpectedly_connected(target, *, timeout):
            return successful

        with (mock.patch.object(EGRESS_PROBE.os, "geteuid", return_value=0),
              self.assertRaisesRegex(
                  EGRESS_PROBE.UnexpectedReachability,
                  "restricted guest unexpectedly reached")):
            EGRESS_PROBE.assert_restricted_unreachable(
                ["8.8.8.8"], control_ip="8.8.8.8", runner=successful_routes,
                connector=unexpectedly_connected)
        self.assertTrue(successful.closed)
        self.assertFalse(successful_routes.routes)

    def test_ci_and_smoke_adapters_use_shared_full_argv_builder(self):
        adapter = CONTRACT.read_text()
        smoke_adapter = (ROOT / "lib/vm/host-launcher.sh").read_text()
        probe = (ROOT / "tests/ci-kvm-shared-launch-probe.py").read_text()
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("--ci-argv --mode \"$mode\"", adapter)
        self.assertIn("--smoke-argv", smoke_adapter)
        self.assertIn("build_ci_qemu_argv", probe)
        self.assertIn("-S", probe)
        self.assertIn("RuntimeMaxSec=12s", probe)
        self.assertIn("HOSTED_SYSTEMD_TRANSIENT_QEMU=NOT_RUN", probe)
        self.assertIn("PRODUCTION_SYSTEMD_VM_UNIT=NOT_RUN", probe)
        self.assertIn("Probe shared QEMU builder with bounded disposable KVM launch", workflow)

    def test_generated_nocloud_seed_separates_cloud_and_network_config(self):
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        generator_start = 'python3 - <<\'PY\' >"$tmp/user-data"\n'
        generator_end = '\nPY\ncat >"$tmp/meta-data"'
        generator = stage.split(generator_start, 1)[1].split(generator_end, 1)[0]
        with tempfile.TemporaryDirectory(prefix="ci-kvm-nocloud-seed-") as temporary:
            network_path = pathlib.Path(temporary) / "network-config"
            environment = {
                "LM_CI_REPO": str(ROOT),
                "LM_CI_PUBLIC_KEY": (
                    "ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
                    "synthetic-ci-schema-test"),
                "LM_CI_NETWORK_CONFIG": str(network_path),
            }
            generated = subprocess.run(
                [sys.executable, "-I", "-c", generator], cwd=ROOT, env=environment,
                capture_output=True, text=True, timeout=10, check=True)
            self.assertTrue(generated.stdout.startswith("#cloud-config\n"))
            user_data = json.loads(generated.stdout.split("\n", 1)[1])
            network = json.loads(network_path.read_text(encoding="utf-8"))

        self.assertNotIn("network", user_data)
        self.assertEqual(user_data["users"][0]["ssh_authorized_keys"],
                         [environment["LM_CI_PUBLIC_KEY"]])
        self.assertIn("runcmd", user_data)
        sudoers_entries = [entry for entry in user_data["write_files"]
                           if entry.get("path") ==
                           "/etc/sudoers.d/lm-ci-kvm-egress-probe"]
        self.assertEqual(len(sudoers_entries), 1)
        self.assertEqual(sudoers_entries[0]["permissions"], "0440")
        self.assertEqual(
            sudoers_entries[0]["content"],
            "mester ALL=(root) NOPASSWD: /usr/local/libexec/lm-ci-kvm-egress-probe\n")
        self.assertNotIn("NOPASSWD:ALL", sudoers_entries[0]["content"])
        stage = (ROOT / "tests/ci-kvm-stage.sh").read_text()
        self.assertIn("apt-get install -y --no-install-recommends sudo", stage)
        self.assertEqual(network["version"], 2)
        self.assertEqual(network["renderer"], "networkd")
        self.assertEqual(network["ethernets"], {
            "qemu-virtio": {
                "match": {"driver": "virtio_net"},
                "dhcp4": True,
                "dhcp6": False,
                "accept-ra": False,
            },
        })
        iso_inputs = stage.split(
            'genisoimage -quiet -output "$seed" -volid cidata -joliet -rock \\\n', 1)[1].split(
                "\nbase_virtual_bytes", 1)[0]
        for filename in ("user-data", "meta-data", "network-config"):
            self.assertIn(f'"$tmp/{filename}"', iso_inputs)

    def test_boot_modes_share_loopback_forward_and_ssh_trust_options(self):
        command = f'''source {CONTRACT!s}
printf 'INITIAL=%s\\n' "$(ci_kvm_netdev 43210 0)"
printf 'RESTRICTED=%s\\n' "$(ci_kvm_netdev 43210 1)"
qemu_initial=(); ci_kvm_qemu_args initial /tmp/guest.qcow2 /tmp/seed.iso /tmp/serial.log 43210 qemu_initial
qemu_restart=(); ci_kvm_qemu_args restricted-restart /tmp/guest.qcow2 /tmp/seed.iso /tmp/serial.log 43210 qemu_restart
printf 'INITIAL_QEMU='; printf '%s\\0' "${{qemu_initial[@]}}"
printf 'RESTART_QEMU='; printf '%s\\0' "${{qemu_restart[@]}}"
batch=(); ci_kvm_ssh_args mester@127.0.0.1 /tmp/key 43210 /tmp/known batch batch
pty=(); ci_kvm_ssh_args mester@127.0.0.1 /tmp/key 43210 /tmp/known tty pty
printf 'BATCH='; printf '%s\\0' "${{batch[@]}}"
printf 'PTY='; printf '%s\\0' "${{pty[@]}}"
'''
        result = subprocess.run(
            ["bash", "-c", command], cwd=ROOT, capture_output=True,
            timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        text, nul_data = result.stdout.split(b"INITIAL_QEMU=", 1)
        self.assertIn(
            b"INITIAL=user,id=net0,hostfwd=tcp:127.0.0.1:43210-:22",
            text,
        )
        self.assertIn(
            b"RESTRICTED=user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:43210-:22",
            text,
        )
        self.assertNotIn(b"hostfwd=tcp:0.0.0.0", text)
        initial_qemu, nul_data = nul_data.split(b"RESTART_QEMU=", 1)
        restart_qemu, nul_data = nul_data.split(b"BATCH=", 1)
        initial_qemu_args = initial_qemu.rstrip(b"\0").split(b"\0")
        restart_qemu_args = restart_qemu.rstrip(b"\0").split(b"\0")
        initial_netdev = initial_qemu_args[initial_qemu_args.index(b"-netdev") + 1]
        restart_netdev = restart_qemu_args[restart_qemu_args.index(b"-netdev") + 1]
        self.assertIn(b"restrict=on", restart_netdev)
        self.assertNotIn(b"restrict=on", initial_netdev)
        self.assertIn(b"hostfwd=tcp:127.0.0.1:43210-:22", initial_netdev)
        self.assertIn(b"hostfwd=tcp:127.0.0.1:43210-:22", restart_netdev)
        self.assertEqual(initial_qemu_args, [item.encode() for item in QEMU_BUILDER.build_ci_qemu_argv(
            mode="initial", disk_path="/tmp/guest.qcow2", seed_iso="/tmp/seed.iso",
            serial_log="/tmp/serial.log", ssh_port=43210)])
        self.assertEqual(restart_qemu_args, [item.encode() for item in QEMU_BUILDER.build_ci_qemu_argv(
            mode="restricted-restart", disk_path="/tmp/guest.qcow2", seed_iso="/tmp/seed.iso",
            serial_log="/tmp/serial.log", ssh_port=43210)])
        restart_qemu_args[restart_qemu_args.index(b"-netdev") + 1] = initial_netdev
        self.assertEqual(initial_qemu_args, restart_qemu_args)
        self.assertTrue(any(arg.startswith(b"file=/tmp/guest.qcow2,") for arg in initial_qemu_args))
        self.assertTrue(any(arg.startswith(b"file=/tmp/seed.iso,") for arg in initial_qemu_args))
        self.assertIn(b"file:/tmp/serial.log", initial_qemu_args)
        batch_raw, pty_raw = nul_data.split(b"PTY=", 1)
        batch = batch_raw.rstrip(b"\0").split(b"\0")
        pty = pty_raw.rstrip(b"\0").split(b"\0")
        for args in (batch, pty):
            self.assertIn(b"StrictHostKeyChecking=yes", args)
            self.assertIn(b"UserKnownHostsFile=/tmp/known", args)
            self.assertIn(b"GlobalKnownHostsFile=/dev/null", args)
            self.assertIn(b"ProxyCommand=none", args)
            self.assertIn(b"ProxyJump=none", args)
            self.assertIn(b"IdentitiesOnly=yes", args)
            self.assertIn(b"IdentityAgent=none", args)
            self.assertIn(b"-p", args)
            self.assertEqual(args[args.index(b"-p") + 1], b"43210")
        self.assertIn(b"-T", batch)
        self.assertIn(b"-tt", pty)


class LocalSshReadinessTests(unittest.TestCase):
    """Use a temporary real sshd to prove auth-success and remote-status behavior."""

    @classmethod
    def setUpClass(cls):
        cls.ssh = shutil.which("ssh")
        cls.sshd = shutil.which("sshd")
        cls.keygen = shutil.which("ssh-keygen")
        cls.keyscan = shutil.which("ssh-keyscan")
        if not all((cls.ssh, cls.sshd, cls.keygen, cls.keyscan)):
            raise unittest.SkipTest("local OpenSSH server/client tools are unavailable")
        cls.temp = tempfile.TemporaryDirectory(prefix="ci-kvm-readiness-sshd-")
        cls.root = pathlib.Path(cls.temp.name)
        cls.sshd_process = None
        cls.addClassCleanup(cls.cleanup_resources)
        cls.username = pwd.getpwuid(os.getuid()).pw_name
        cls.port = free_port()
        cls.client_key = cls.root / "client-key"
        cls.host_key = cls.root / "host-key"
        cls.authorized_keys = cls.root / "authorized_keys"
        cls.known_hosts = cls.root / "known_hosts"
        cls.config = cls.root / "sshd_config"
        cls.pid_file = cls.root / "sshd.pid"
        for key in (cls.client_key, cls.host_key):
            subprocess.run(
                [cls.keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10,
            )
        cls.authorized_keys.write_text(cls.client_key.with_suffix(".pub").read_text())
        cls.authorized_keys.chmod(0o600)
        permit_root = "yes" if os.getuid() == 0 else "no"
        cls.config.write_text(
            f"Port {cls.port}\nListenAddress 127.0.0.1\nHostKey {cls.host_key}\n"
            f"PidFile {cls.pid_file}\nAuthorizedKeysFile {cls.authorized_keys}\n"
            f"StrictModes no\nUsePAM no\nPasswordAuthentication no\n"
            f"KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
            f"PermitRootLogin {permit_root}\nAllowUsers {cls.username}\n"
            "AllowTcpForwarding no\nX11Forwarding no\nPermitTunnel no\n"
            "UseDNS no\nLogLevel QUIET\n"
        )
        cls.config.chmod(0o600)
        check = subprocess.run(
            [cls.sshd, "-t", "-f", str(cls.config)], capture_output=True,
            timeout=5, check=False,
        )
        if check.returncode:
            raise RuntimeError(
                "temporary sshd config validation failed: "
                + check.stderr.decode("utf-8", errors="replace")[:300]
            )
        cls.sshd_process = subprocess.Popen(
            [cls.sshd, "-D", "-e", "-f", str(cls.config)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
        )
        until = time.monotonic() + 5
        while time.monotonic() < until:
            if cls.sshd_process.poll() is not None:
                raise RuntimeError("temporary sshd exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.02)
        else:
            raise RuntimeError("temporary sshd did not become ready within 5s")
        scan = subprocess.run(
            [cls.keyscan, "-T", "2", "-t", "ed25519", "-p", str(cls.port), "127.0.0.1"],
            capture_output=True, timeout=5, check=False,
        )
        if scan.returncode or not scan.stdout:
            raise RuntimeError("temporary sshd host key scan failed")
        cls.known_hosts.write_bytes(scan.stdout)
        cls.known_hosts.chmod(0o600)

    @classmethod
    def cleanup_resources(cls):
        process = getattr(cls, "sshd_process", None)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        temp = getattr(cls, "temp", None)
        if temp is not None:
            temp.cleanup()

    def run_remote(self, command: str, *, known_hosts: pathlib.Path | None = None,
                   key: pathlib.Path | None = None,
                   path_prefix: pathlib.Path | None = None) -> subprocess.CompletedProcess[bytes]:
        use_known = known_hosts or self.known_hosts
        use_key = key or self.client_key
        built = subprocess.run(
            ["bash", "-c",
             f"source {CONTRACT!s}; args=(); ci_kvm_ssh_args \"$1\" \"$2\" \"$3\" \"$4\" batch args; printf '%s\\0' \"${{args[@]}}\"",
             "ci-kvm-ssh-test", f"{self.username}@127.0.0.1", str(use_key),
             str(self.port), str(use_known)],
            cwd=ROOT, capture_output=True, timeout=5, check=True,
        )
        if path_prefix is not None:
            command = f"PATH={shlex.quote(str(path_prefix))}:$PATH; {command}"
        args = [self.ssh, *built.stdout.rstrip(b"\0").decode().split("\0"), command]
        return subprocess.run(args, capture_output=True, timeout=8, check=False)

    def classify(self, result: subprocess.CompletedProcess[bytes]) -> str:
        with tempfile.NamedTemporaryFile() as output:
            output.write(result.stdout + result.stderr)
            output.flush()
            classified = subprocess.run(
                ["python3", str(CLASSIFIER), "--exit-status", str(result.returncode),
                 "--input", output.name], capture_output=True, text=True,
                timeout=5, check=True,
            )
        return classified.stdout.strip()

    def test_transport_and_timeout_exit_classes_are_separate(self):
        transport = subprocess.CompletedProcess(
            [self.ssh], 255, b"", b"connect to host 127.0.0.1 port 1: Connection refused\n"
        )
        self.assertEqual(self.classify(transport), "transport-or-forwarding")
        timeout = subprocess.CompletedProcess([self.ssh], 124, b"", b"")
        self.assertEqual(self.classify(timeout), "attempt-timeout")
        remote_timeout = subprocess.CompletedProcess(
            [self.ssh], 124, b"KVM_PERSISTENCE_REMOTE_AUTHENTICATED\n", b""
        )
        self.assertEqual(self.classify(remote_timeout), "persistence-check-timeout")

    @staticmethod
    def generated_readiness(root: pathlib.Path, previous_boot_id: str,
                             binary: pathlib.Path,
                             *, boot_id_file: pathlib.Path | None = None,
                             cloud_init_output: str = "CLOUD_INIT_DONE\n",
                             cloud_init_exit: int = 0,
                            ipv4_address_output: str =
                            "2: enp1s0 inet 192.0.2.2/24 scope global enp1s0\n",
                            ipv4_route_output: str = "default via 192.0.2.1 dev enp1s0\n"
                            ) -> tuple[str, pathlib.Path]:
        systemd_bin = root / "bin"
        systemd_bin.mkdir()
        (systemd_bin / "systemctl").write_text("#!/bin/sh\nexit 1\n")
        (systemd_bin / "systemctl").chmod(0o755)
        (systemd_bin / "python3").write_text(
            "#!/bin/sh\nprintf '%s' " + shlex.quote(cloud_init_output)
            + f"\nexit {cloud_init_exit}\n"
        )
        (systemd_bin / "python3").chmod(0o755)
        ip_script = (
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  "-4 -o addr show scope global") printf "%s" '
            + shlex.quote(ipv4_address_output) + ";;\n"
            '  "-4 route show default") printf "%s" '
            + shlex.quote(ipv4_route_output) + ";;\n"
            "  *) exit 2 ;;\n"
            "esac\n"
        )
        (systemd_bin / "ip").write_text(ip_script)
        (systemd_bin / "ip").chmod(0o755)
        boot_finished = root / "boot-finished"
        boot_finished.touch()
        generated = subprocess.run(
            ["bash", "-c",
             f"source {CONTRACT!s}; ci_kvm_restart_readiness_command "
              f"{shlex.quote(previous_boot_id)} {shlex.quote(str(binary))} "
              f"{shlex.quote(str(boot_finished))} "
              f"{shlex.quote(str(boot_id_file or pathlib.Path('/proc/sys/kernel/random/boot_id')))} "
              "'python3 -I -c fixed-cloud-init-status-adapter'"],
            cwd=ROOT, capture_output=True, text=True, timeout=5, check=True,
        ).stdout
        return f"PATH={shlex.quote(str(systemd_bin))}:$PATH; export PATH; {generated}", boot_finished

    def test_authenticated_ssh_readiness_is_independent_of_persistence(self):
        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-ready-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            # Socket-activated SSH can answer authenticated requests while the
            # aggregate ssh.service unit reports inactive after reboot. The
            # workspace fixture is intentionally absent: SSH/boot readiness
            # must still succeed and persistence is checked separately.
            remote_command, _ = self.generated_readiness(
                root, "00000000-0000-0000-0000-000000000000", binary
            )
            remote = self.run_remote(remote_command)
        self.assertEqual(remote.returncode, 0, remote.stderr.decode(errors="replace"))
        self.assertEqual(self.classify(remote), "ready")
        self.assertIn(b"KVM_RESTART_REMOTE_AUTHENTICATED", remote.stdout)
        self.assertIn(b"KVM_RESTART_REMOTE_READY", remote.stdout)
        self.assertIn(b"KVM_RESTART_IPV4_READY", remote.stdout)

        self.assertIn(b"KVM_RESTART_REMOTE_NOTE=ssh-service-inactive", remote.stdout)

        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-ipv4-address-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            command, _ = self.generated_readiness(
                root, "00000000-0000-0000-0000-000000000000", binary,
                ipv4_address_output="")
            result = self.run_remote(command)
            self.assertEqual(result.returncode, 49)
            self.assertIn(b"ipv4-address-missing", result.stdout)

        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-no-default-route-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            command, _ = self.generated_readiness(
                root, "00000000-0000-0000-0000-000000000000", binary,
                ipv4_route_output="")
            result = self.run_remote(command)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertEqual(self.classify(result), "ready")
            self.assertIn(b"KVM_RESTART_REMOTE_READY", result.stdout)

        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-boot-id-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            current_boot_id = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            remote_command, _ = self.generated_readiness(root, current_boot_id, binary)
            unchanged = self.run_remote(remote_command)
        self.assertEqual(unchanged.returncode, 44)
        self.assertEqual(self.classify(unchanged), "remote-guest-boot-id-unchanged")

        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-missing-boot-id-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            remote_command, _ = self.generated_readiness(
                root, "00000000-0000-0000-0000-000000000000", binary,
                boot_id_file=root / "missing-boot-id",
            )
            missing_id = self.run_remote(remote_command)
        self.assertEqual(missing_id.returncode, 47)
        self.assertEqual(self.classify(missing_id), "remote-guest-boot-id-unavailable")

        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-cloud-init-degraded-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            remote_command, _ = self.generated_readiness(
                root, "00000000-0000-0000-0000-000000000000", binary,
                cloud_init_output="CLOUD_INIT_FAILED\n",
                cloud_init_exit=42,
            )
            degraded = self.run_remote(remote_command)
        self.assertEqual(degraded.returncode, 46)
        self.assertEqual(self.classify(degraded), "remote-cloud-init-error")

        with tempfile.TemporaryDirectory(prefix="ci-kvm-remote-cloud-init-running-") as directory:
            root = pathlib.Path(directory)
            binary = root / "opencode"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
            remote_command, _ = self.generated_readiness(
                root, "00000000-0000-0000-0000-000000000000", binary,
                cloud_init_output="CLOUD_INIT_RUNNING\\nCLOUD_INIT_DIAG result=RUNNING\\n",
                cloud_init_exit=10,
            )
            running = self.run_remote(remote_command)
        self.assertEqual(running.returncode, 45)
        self.assertEqual(self.classify(running), "remote-cloud-init-not-ready")

        mismatch = self.known_hosts.parent / "wrong_known_hosts"
        wrong_type, wrong_key, *_ = self.client_key.with_suffix(".pub").read_text().split()
        mismatch.write_text(f"[127.0.0.1]:{self.port} {wrong_type} {wrong_key}\n")
        failed = self.run_remote("true", known_hosts=mismatch)
        self.assertEqual(failed.returncode, 255)
        self.assertEqual(self.classify(failed), "host-key-verification")

        wrong_key = self.known_hosts.parent / "wrong-client-key"
        subprocess.run(
            [self.keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(wrong_key)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10,
        )
        failed = self.run_remote("true", key=wrong_key)
        self.assertEqual(failed.returncode, 255)
        self.assertEqual(self.classify(failed), "authentication-or-ssh-negotiation")

    @staticmethod
    def generated_persistence_check(path: pathlib.Path, content_sha256: str,
                                    *, uid: int | None = None, gid: int | None = None,
                                    home: pathlib.Path | None = None,
                                    mount_sha256: str = "") -> str:
        uid = os.getuid() if uid is None else uid
        gid = os.getgid() if gid is None else gid
        home = pathlib.Path(pwd.getpwuid(os.getuid()).pw_dir) if home is None else home
        generated = subprocess.run(
            ["bash", "-c",
             f"source {CONTRACT!s}; ci_kvm_persistence_check_command \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6\"",
             "persistence-contract", str(path), str(uid), str(gid), str(home),
             content_sha256, mount_sha256],
            cwd=ROOT, capture_output=True, text=True, timeout=5, check=True,
        ).stdout
        return generated

    @staticmethod
    def generated_persistence_create(path: pathlib.Path, content: str) -> str:
        uid = os.getuid()
        gid = os.getgid()
        home = pwd.getpwuid(uid).pw_dir
        return subprocess.run(
            ["bash", "-c",
             f"source {CONTRACT!s}; ci_kvm_persistence_create_command \"$1\" \"$2\" \"$3\" \"$4\" \"$5\"",
             "persistence-create-contract", str(path), content, str(uid), str(gid), home],
            cwd=ROOT, capture_output=True, text=True, timeout=5, check=True,
        ).stdout

    @staticmethod
    def generated_persistence_flush(path: pathlib.Path) -> str:
        uid = os.getuid()
        gid = os.getgid()
        home = pwd.getpwuid(uid).pw_dir
        return subprocess.run(
            ["bash", "-c",
             f"source {CONTRACT!s}; ci_kvm_persistence_flush_command \"$1\" \"$2\" \"$3\" \"$4\"",
             "persistence-flush-contract", str(path), str(uid), str(gid), home],
            cwd=ROOT, capture_output=True, text=True, timeout=5, check=True,
        ).stdout

    def test_persistence_flush_is_bounded_contract_and_failure_is_classified(self):
        with tempfile.TemporaryDirectory(prefix="ci-kvm-persistence-flush-") as directory:
            root = pathlib.Path(directory)
            fixture = root / "flush-proof"
            fixture.write_text("synthetic flush fixture")
            fixture.chmod(0o600)
            command = self.generated_persistence_flush(fixture)
            success = self.run_remote(command)
            self.assertEqual(success.returncode, 0, success.stderr.decode(errors="replace"))
            self.assertEqual(self.classify(success), "persistence-flush-pass")
            self.assertIn(b"KVM_PERSISTENCE_FLUSH=PASS", success.stdout)

            missing = self.run_remote(
                self.generated_persistence_flush(root / "missing-fixture")
            )
            self.assertEqual(missing.returncode, 50)
            self.assertEqual(self.classify(missing), "persistence-fixture-not-regular")

            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_sync = fake_bin / "sync"
            fake_sync.write_text("#!/bin/sh\nexit 1\n")
            fake_sync.chmod(0o755)
            failed_flush = self.run_remote(command, path_prefix=fake_bin)
            self.assertEqual(failed_flush.returncode, 50)
            self.assertEqual(
                self.classify(failed_flush), "persistence-filesystem-flush-failed"
            )

    def test_persistence_creator_is_private_and_refuses_preexisting_symlinks(self):
        content = "synthetic create contract content"
        with tempfile.TemporaryDirectory(prefix="ci-kvm-persistence-create-") as directory:
            root = pathlib.Path(directory)
            fixture = root / "workspace with spaces" / "persisted fixture.bin"
            fixture.parent.mkdir(mode=0o700)

            created = self.run_remote(self.generated_persistence_create(fixture, content))
            self.assertEqual(created.returncode, 0, created.stderr.decode(errors="replace"))
            self.assertEqual(self.classify(created), "persistence-create-pass")
            self.assertEqual(fixture.read_text(), content)
            self.assertEqual(fixture.stat().st_uid, os.getuid())
            self.assertEqual(fixture.stat().st_gid, os.getgid())
            self.assertEqual(fixture.stat().st_mode & 0o777, 0o600)

            fixture.write_text("existing bytes must remain")
            fixture.chmod(0o600)
            refused = self.run_remote(self.generated_persistence_create(fixture, content))
            self.assertEqual(refused.returncode, 50)
            self.assertEqual(self.classify(refused), "persistence-fixture-path-preoccupied")
            self.assertEqual(fixture.read_text(), "existing bytes must remain")

            fixture.unlink()
            target = fixture.parent / "target"
            target.write_text("symlink target must remain")
            fixture.symlink_to(target.name)
            refused = self.run_remote(self.generated_persistence_create(fixture, content))
            self.assertEqual(refused.returncode, 50)
            self.assertEqual(self.classify(refused), "persistence-fixture-path-preoccupied")
            self.assertEqual(target.read_text(), "symlink target must remain")

    def test_persistence_probe_proves_path_owner_content_and_same_root_mount(self):
        content = b"synthetic persistence proof only"
        content_sha256 = hashlib.sha256(content).hexdigest()
        with tempfile.TemporaryDirectory(prefix="ci-kvm-persistence-") as directory:
            root = pathlib.Path(directory)
            fixture = root / "workspace with spaces" / "persisted fixture.bin"
            fixture.parent.mkdir(mode=0o700)
            fixture.write_bytes(content)
            fixture.chmod(0o600)

            pre_command = self.generated_persistence_check(fixture, content_sha256)
            pre = self.run_remote(pre_command)
            self.assertEqual(pre.returncode, 0, pre.stderr.decode(errors="replace"))
            self.assertEqual(self.classify(pre), "persistence-pass")
            self.assertIn(
                f"KVM_PERSISTENCE_CONTENT_SHA256={content_sha256}".encode(), pre.stdout
            )
            mount_line = next(
                line for line in pre.stdout.decode().splitlines()
                if line.startswith("KVM_PERSISTENCE_MOUNT_SHA256=")
            )
            mount_sha256 = mount_line.split("=", 1)[1]
            self.assertRegex(mount_sha256, r"^[0-9a-f]{64}$")

            post = self.run_remote(
                self.generated_persistence_check(
                    fixture, content_sha256, mount_sha256=mount_sha256
                )
            )
            self.assertEqual(post.returncode, 0, post.stderr.decode(errors="replace"))
            self.assertEqual(self.classify(post), "persistence-pass")

            missing = fixture.parent / "missing.bin"
            result = self.run_remote(
                self.generated_persistence_check(missing, content_sha256)
            )
            self.assertEqual(result.returncode, 50)
            self.assertEqual(self.classify(result), "persistence-fixture-missing")

            wrong_home = self.run_remote(
                self.generated_persistence_check(
                    fixture, content_sha256, home=pathlib.Path("/not/the/ssh/home")
                )
            )
            self.assertEqual(self.classify(wrong_home), "persistence-home-mismatch")

            wrong_uid = self.run_remote(
                self.generated_persistence_check(
                    fixture, content_sha256, uid=os.getuid() + 1
                )
            )
            self.assertEqual(self.classify(wrong_uid), "persistence-identity-mismatch")

            fixture.chmod(0o644)
            result = self.run_remote(
                self.generated_persistence_check(fixture, content_sha256)
            )
            self.assertEqual(self.classify(result), "persistence-fixture-mode-mismatch")
            fixture.chmod(0o600)

            fixture.write_bytes(b"different content")
            fixture.chmod(0o600)
            result = self.run_remote(
                self.generated_persistence_check(fixture, content_sha256)
            )
            self.assertEqual(self.classify(result), "persistence-fixture-content-mismatch")

            fixture.chmod(0o600)
            fixture.parent.chmod(0o755)
            bad_parent = self.run_remote(
                self.generated_persistence_check(fixture, content_sha256)
            )
            self.assertEqual(self.classify(bad_parent), "persistence-parent-owner-or-mode")
            fixture.parent.chmod(0o700)

            fixture.unlink()
            target = fixture.parent / "outside-target"
            target.write_bytes(content)
            target.chmod(0o600)
            fixture.symlink_to(target.name)
            result = self.run_remote(
                self.generated_persistence_check(fixture, content_sha256)
            )
            self.assertEqual(self.classify(result), "persistence-fixture-symlink")

            fixture.unlink()
            fixture.write_bytes(content)
            fixture.chmod(0o600)
            result = self.run_remote(
                self.generated_persistence_check(
                    fixture, content_sha256,
                    mount_sha256="0" * 64,
                )
            )
            self.assertEqual(self.classify(result), "persistence-mount-identity-changed")

            fake_bin = root / "fake-findmnt"
            fake_bin.mkdir()
            fake_findmnt = fake_bin / "findmnt"
            fake_findmnt.write_text("#!/bin/sh\nprintf '%s\\n' 'workspace 0:99 tmpfs'\n")
            fake_findmnt.chmod(0o755)
            nonroot = self.run_remote(
                self.generated_persistence_check(fixture, content_sha256),
                path_prefix=fake_bin,
            )
            self.assertEqual(
                self.classify(nonroot), "persistence-fixture-not-on-root-filesystem"
            )

            fake_findmnt.write_text("#!/bin/sh\nexit 1\n")
            unavailable = self.run_remote(
                self.generated_persistence_check(fixture, content_sha256),
                path_prefix=fake_bin,
            )
            self.assertEqual(
                self.classify(unavailable), "persistence-mount-identity-unavailable"
            )


if __name__ == "__main__":
    unittest.main()
