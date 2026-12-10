#!/usr/bin/python3
"""Exercise the QEMU slirp restrict filter with bounded TCP controls."""

from __future__ import annotations

import argparse
import contextlib
import errno
import ipaddress
import os
import signal
import socket
import subprocess
import sys
from collections.abc import Callable, Sequence

PROXY_TARGET = ("10.0.2.100", 3128)
MAX_PROVIDER_IPS = 4
CONNECT_TIMEOUT = 2
IP_TIMEOUT = 3
IP_COMMAND = "/usr/sbin/ip"
SLIRP_GATEWAY = ipaddress.IPv4Address("10.0.2.2")
SLIRP_NETWORK = ipaddress.IPv4Network("10.0.2.0/24")
# Upstream source review of QEMU 8.2.2/libslirp 4.7.0 and QEMU
# 10.2.1/libslirp 4.9.1 shows restrict=on reaches libslirp, whose restricted
# TCP path sends RST|ACK for a new non-guestfwd SYN. Linux reports that
# connect-time reset as ECONNREFUSED. CI uses ubuntu-26.04 and installs the
# unpinned qemu-system-x86 package, so run #384's package versions are
# unverified. Other errors are inconclusive.
RESTRICTED_REJECTION_ERRNOS = frozenset((errno.ECONNREFUSED,))

Connector = Callable[..., object]
Runner = Callable[..., subprocess.CompletedProcess[str]]


class ProbeFailure(RuntimeError):
    """A route/probe result was unavailable or could not be proven safely."""


class UnexpectedReachability(ProbeFailure):
    """A TCP connection unexpectedly succeeded."""


class ProbeCancelled(BaseException):
    """SIGTERM received; route cleanup still runs before this is reported."""


def _provider_addresses(provider_ips: Sequence[str]) -> list[str]:
    if (not isinstance(provider_ips, (list, tuple))
            or not 1 <= len(provider_ips) <= MAX_PROVIDER_IPS):
        raise ValueError("probe requires one to four resolved provider IPv4 addresses")
    result = []
    for value in provider_ips:
        if not isinstance(value, str):
            raise ValueError("provider address is not an IPv4 literal")
        address = ipaddress.ip_address(value)
        if address.version != 4 or not address.is_global:
            raise ValueError("probe requires public IPv4 literals")
        normalized = str(address)
        if normalized in result:
            raise ValueError("provider address list contains duplicates")
        result.append(normalized)
    return result


def assert_initial_reachable(provider_ips: Sequence[str], *,
                             connector: Connector | None = None) -> str:
    """Require a TCP positive control in the still-unrestricted guest."""
    if connector is None:
        connector = socket.create_connection
    addresses = _provider_addresses(provider_ips)
    for address in addresses:
        try:
            connection = connector((address, 443), timeout=CONNECT_TIMEOUT)
        except OSError:
            continue
        try:
            return address
        finally:
            close = getattr(connection, "close", None)
            if close is not None:
                close()
    raise ProbeFailure("no resolved provider endpoint passed the initial TCP control")


def _run_ip(arguments: Sequence[str], *, runner: Runner) -> str:
    try:
        result = runner(
            [IP_COMMAND, "-4", *arguments], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=IP_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise ProbeFailure("guest route command was unavailable") from error
    if result.returncode != 0:
        raise ProbeFailure("guest route command failed")
    if not isinstance(result.stdout, str):
        raise ProbeFailure("guest route command returned malformed output")
    return result.stdout


def _route_fields(line: str) -> dict[str, str]:
    fields = line.split()
    result = {}
    route_keys = frozenset(("dev", "proto", "scope", "src", "via"))
    index = 1
    while index < len(fields):
        key = fields[index]
        if key in route_keys:
            if key in result or index + 1 >= len(fields) or not fields[index + 1]:
                raise ProbeFailure("guest route output was ambiguous or malformed")
            result[key] = fields[index + 1]
            index += 2
        else:
            # `ip -o route get` may append ancillary fields such as `uid 0`
            # and the standalone `cache` marker. They do not alter route choice.
            index += 1
    return {"destination": fields[0], **result} if fields else {}


def _assert_no_default_route(runner: Runner) -> None:
    if _run_ip(["route", "show", "default"], runner=runner).strip():
        raise ProbeFailure("restricted guest unexpectedly has a default route")


def _slirp_link(runner: Runner) -> tuple[str, str]:
    """Identify only the default QEMU 10.0.2.0/24 connected route."""
    # A scope selector suppresses the printed scope field, so inspect the
    # unfiltered table and validate the route's reported scope explicitly.
    output = _run_ip(["-o", "route", "show"], runner=runner)
    candidates = []
    for line in output.splitlines():
        route = _route_fields(line)
        if route.get("destination") != str(SLIRP_NETWORK):
            continue
        candidates.append(route)
    if len(candidates) != 1:
        raise ProbeFailure("the unique QEMU slirp connected route is unavailable")
    route = candidates[0]
    try:
        source_address = ipaddress.IPv4Address(route.get("src", ""))
    except ipaddress.AddressValueError as error:
        raise ProbeFailure("QEMU slirp connected route has no valid source") from error
    if (route.get("proto") != "kernel" or route.get("scope") != "link"
            or not route.get("dev") or source_address not in SLIRP_NETWORK
            or SLIRP_GATEWAY not in SLIRP_NETWORK):
        raise ProbeFailure("QEMU slirp connected route is not the expected link route")
    interface, source = route["dev"], str(source_address)
    _assert_lookup(
        _run_ip(["-o", "route", "get", str(SLIRP_GATEWAY)], runner=runner),
        str(SLIRP_GATEWAY), interface=interface, source=source)
    return interface, source


def _assert_lookup(output: str, destination: str, *, interface: str,
                   source: str, gateway: str | None = None) -> None:
    lines = output.splitlines()
    if len(lines) != 1:
        raise ProbeFailure("guest route lookup returned an ambiguous result")
    route = _route_fields(lines[0])
    if (route.get("destination") != destination or route.get("dev") != interface
            or route.get("src") != source or route.get("via") != gateway):
        raise ProbeFailure("guest route lookup did not select the test-owned route")


def _assert_exact_route_absent(address: str, runner: Runner) -> None:
    output = _run_ip(
        ["-o", "route", "show", "exact", f"{address}/32"], runner=runner)
    if output.strip():
        raise ProbeFailure("provider host route already exists; refusing to claim it")


@contextlib.contextmanager
def _block_cancellation_signals():
    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    previous = signal.pthread_sigmask(
        signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def _cleanup_routes(added: Sequence[str], *, interface: str,
                    runner: Runner) -> None:
    errors = False
    with _block_cancellation_signals():
        for address in reversed(added):
            try:
                _run_ip(["route", "del", f"{address}/32", "via",
                         str(SLIRP_GATEWAY), "dev", interface], runner=runner)
            except ProbeFailure:
                errors = True
            try:
                remaining = _run_ip(
                    ["-o", "route", "show", "exact", f"{address}/32"],
                    runner=runner)
                if remaining.strip():
                    errors = True
            except ProbeFailure:
                errors = True
        try:
            _assert_no_default_route(runner)
        except ProbeFailure:
            errors = True
    if errors:
        raise ProbeFailure("test-added route cleanup or post-cleanup verification failed")


def _require_rejected(target: tuple[str, int], *, connector: Connector) -> None:
    try:
        connection = connector(target, timeout=CONNECT_TIMEOUT)
    except OSError as error:
        if error.errno in RESTRICTED_REJECTION_ERRNOS:
            return
        raise ProbeFailure(
            "TCP probe failed with an error not established as restricted-filter rejection") from error
    try:
        raise UnexpectedReachability(
            "restricted guest unexpectedly reached an upstream/proxy endpoint")
    finally:
        close = getattr(connection, "close", None)
        if close is not None:
            close()


def assert_restricted_unreachable(provider_ips: Sequence[str], *, control_ip: str,
                                  runner: Runner | None = None,
                                  connector: Connector | None = None) -> None:
    """Route each /32 through QEMU slirp, prove lookup, probe, then clean up."""
    if os.geteuid() != 0:
        raise ProbeFailure("restricted probe requires its explicit noninteractive sudo grant")
    if runner is None:
        runner = subprocess.run
    if connector is None:
        connector = socket.create_connection
    addresses = _provider_addresses(provider_ips)
    if control_ip not in addresses:
        raise ValueError("initial positive-control endpoint is absent from the provider list")
    addresses = [control_ip, *(value for value in addresses if value != control_ip)]
    added: list[str] = []
    interface = ""
    source = ""
    try:
        _assert_no_default_route(runner)
        interface, source = _slirp_link(runner)
        for address in addresses:
            _assert_exact_route_absent(address, runner)
            # Do not allow a cancellation between a successful route add and
            # recording ownership of the exact route that must be removed.
            with _block_cancellation_signals():
                _run_ip(["route", "add", f"{address}/32", "via",
                         str(SLIRP_GATEWAY), "dev", interface], runner=runner)
                added.append(address)
            _assert_lookup(
                _run_ip(["-o", "route", "get", address], runner=runner), address,
                interface=interface, source=source, gateway=str(SLIRP_GATEWAY))
            _require_rejected((address, 443), connector=connector)
        _require_rejected(PROXY_TARGET, connector=connector)
    finally:
        _cleanup_routes(added, interface=interface, runner=runner)


def _term_to_exception(_signum, _frame):
    raise ProbeCancelled()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--control", action="store_true")
    modes.add_argument("--restricted", action="store_true")
    parser.add_argument("--control-ip")
    parser.add_argument("provider_ips", nargs="*")
    try:
        args = parser.parse_args(argv)
        if args.control:
            if args.control_ip is not None:
                return 64
            address = assert_initial_reachable(args.provider_ips)
            print(f"KVM_EGRESS_CONTROL_PASS {address}")
            return 0
        if not args.control_ip:
            return 64
        old_term_handler = signal.signal(signal.SIGTERM, _term_to_exception)
        try:
            assert_restricted_unreachable(
                args.provider_ips, control_ip=args.control_ip)
        finally:
            signal.signal(signal.SIGTERM, old_term_handler)
        print("KVM_EGRESS_RESTRICTED_PASS default_route=absent routes=clean")
        return 0
    except ProbeCancelled:
        return 143
    except KeyboardInterrupt:
        return 130
    except (ProbeFailure, ValueError, OSError, subprocess.SubprocessError):
        print("KVM_EGRESS_PROBE_FAILURE: route/control evidence was inconclusive",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
