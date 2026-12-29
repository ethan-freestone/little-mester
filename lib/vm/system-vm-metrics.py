#!/usr/bin/env python3
"""Private Unix-socket read-only host metrics endpoint for isolated guests."""

from __future__ import annotations

import collections
import http.server
import importlib.util
import json
import os
import pathlib
import secrets
import socket
import socketserver
import stat
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit


DEFAULT_SOCKET = pathlib.Path("/run/little-mester-vm-metrics/metrics.sock")
SOCKET_ENVIRONMENT_VARIABLE = "LM_VM_METRICS_SOCKET"
GUEST_PORT = 19532
MAX_HISTORY = 60
MAX_RESPONSE = 16 * 1024
MAX_HISTORY_RESPONSE = 32 * 1024
MIN_SAMPLE_INTERVAL = 0.4


def configured_socket_path(value: str | None) -> pathlib.Path:
    """Select a bounded private Unix endpoint for this instance's guestfwd."""
    if value is None:
        return DEFAULT_SOCKET
    if (not isinstance(value, str) or value == "/" or not value.startswith("/")
            or ".." in pathlib.PurePosixPath(value).parts
            or str(pathlib.PurePosixPath(value)) != value
            or any(character.isspace() or character in ("\0", ",") for character in value)
            or len(os.fsencode(value)) > 100):
        raise ValueError(f"{SOCKET_ENVIRONMENT_VARIABLE} must be a bounded normalized absolute path")
    return pathlib.Path(value)


# Every instance uses a private filesystem socket owned by its VM identity.
SOCKET_PATH = configured_socket_path(os.environ.get(SOCKET_ENVIRONMENT_VARIABLE))


def load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).with_name(filename))
    if spec is None or spec.loader is None:
        raise RuntimeError("fixed host metrics helper is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


contract = load("system_vm_metrics_contract", "parent-metrics.py")
collector = load("system_vm_metrics_collector", "parent-metrics-collect.py")
RUN_ID = secrets.token_hex(16)
HISTORY = collections.deque(maxlen=MAX_HISTORY)
LOCK = threading.Lock()
LAST_SAMPLE = 0.0
SEQUENCE = 0


def _public_snapshot(snapshot: dict) -> dict:
    def available(name: str):
        category = snapshot[name]
        return category["value"] if category["status"] == "ok" else None

    gpu_values = available("gpus")
    cpu = available("cpu")
    memory = available("memory")
    gpus = gpu_values if isinstance(gpu_values, list) else []
    temperatures = available("temperatures")
    return {
        "source": "host",
        "run_id": snapshot["run_id"],
        "sequence": snapshot["sequence"],
        "timestamp": snapshot["sampled_at"],
        "cpu": cpu,
        "memory": memory,
        "gpu": gpus,
        "availability": {
            name: ("available" if snapshot[name]["status"] == "ok"
                   else snapshot[name]["error"])
            for name in ("cpu", "memory", "gpus", "temperatures")
        },
        "temperatures": temperatures,
    }


def sample() -> dict:
    global LAST_SAMPLE, SEQUENCE
    now = time.monotonic()
    with LOCK:
        if HISTORY and now - LAST_SAMPLE < MIN_SAMPLE_INTERVAL:
            return HISTORY[-1]["payload"]
        SEQUENCE += 1
        adapters = collector.linux_proc_adapters(
            gpu_adapter=collector.nvidia_smi_adapter(), temperatures_adapter=None)
        snapshot = collector.collect_snapshot(run_id=RUN_ID, sequence=SEQUENCE, adapters=adapters,
                                              budget_seconds=0.4)
        # Validate the canonical schema before deriving the limited display shape.
        contract.validate_snapshot(snapshot)
        payload = _public_snapshot(snapshot)
        gpu = payload["gpu"][0] if payload["gpu"] else {}
        total = gpu.get("memory_total_mb", 0)
        history_item = {
            "run_id": payload["run_id"],
            "sequence": payload["sequence"],
            "timestamp": payload["timestamp"],
            "gpu_util": gpu.get("utilization_percent"),
            "vram_pct": (round(gpu["memory_used_mb"] * 100 / total, 1)
                         if total > 0 else None),
            "gpu_temp": gpu.get("temperature_c"),
            "availability": payload["availability"],
        }
        HISTORY.append({"payload": payload, "history": history_item})
        LAST_SAMPLE = time.monotonic()
        return payload


class MetricsHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LittleMesterHostMetrics/1"
    sys_version = ""

    def log_message(self, _format, *args):
        # Avoid emitting request-controlled data to the host journal.
        return

    def _respond(self, status: int, payload: object,
                 max_response: int = MAX_RESPONSE) -> None:
        try:
            body = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            status, body = 503, b'{"source":"host","unavailable":true}'
        if len(body) > max_response:
            status, body = 503, b'{"source":"host","unavailable":true}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
        try:
            if self.headers.get("Host") != f"10.0.2.100:{GUEST_PORT}":
                self._respond(400, {"error": "invalid_host"})
                return
            parsed = urlsplit(self.path)
            if parsed.scheme or parsed.netloc or parsed.fragment:
                self._respond(400, {"error": "invalid_request"})
                return
            if parsed.path == "/metrics" and not parsed.query:
                self._respond(200, sample())
                return
            if parsed.path == "/history":
                values = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
                if set(values) != {"n"} or len(values["n"]) != 1:
                    self._respond(400, {"error": "invalid_request"})
                    return
                amount = int(values["n"][0])
                if not 1 <= amount <= MAX_HISTORY:
                    self._respond(400, {"error": "invalid_request"})
                    return
                sample()
                with LOCK:
                    result = [item["history"] for item in list(HISTORY)[-amount:]]
                self._respond(200, result, max_response=MAX_HISTORY_RESPONSE)
                return
            self._respond(404, {"error": "not_found"})
        except (ValueError, TypeError):
            self._respond(400, {"error": "invalid_request"})
        except Exception:
            self._respond(503, {"source": "host", "unavailable": True})

    def do_HEAD(self):  # noqa: N802 - explicit method denial
        self._respond(405, {"error": "method_not_allowed"})

    def do_POST(self):  # noqa: N802 - explicit method denial
        self._respond(405, {"error": "method_not_allowed"})

    def do_PUT(self):  # noqa: N802 - explicit method denial
        self._respond(405, {"error": "method_not_allowed"})

    def do_DELETE(self):  # noqa: N802 - explicit method denial
        self._respond(405, {"error": "method_not_allowed"})


class UnixMetricsServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Per-instance filesystem socket private to its VM service identity."""

    address_family = socket.AF_UNIX
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, socket_path: pathlib.Path | str = SOCKET_PATH):
        self.socket_path = pathlib.Path(socket_path)
        self.socket_identity: tuple[int, int, int, int] | None = None
        try:
            # The service's UMask=0177 makes the socket private in the bind()
            # itself. Validate before server_activate() starts listening; a
            # post-bind chmod would leave a readiness window with mode 0700.
            super().__init__(str(self.socket_path), MetricsHandler, bind_and_activate=True)
            self._require_bound_socket_metadata()
        except BaseException:
            self.server_close()
            raise

    def server_bind(self):
        super().server_bind()
        self._require_bound_socket_metadata()

    def _require_bound_socket_metadata(self) -> None:
        info = os.lstat(self.socket_path)
        identity = (info.st_dev, info.st_ino, info.st_uid, info.st_gid)
        if self.socket_identity is not None and identity != self.socket_identity:
            raise PermissionError("metrics Unix socket identity changed during startup")
        # Remember the inode immediately after bind so a failed metadata check
        # can remove only the socket this server instance just created.
        self.socket_identity = identity
        if (not stat.S_ISSOCK(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1):
            raise PermissionError("metrics Unix socket metadata is unsafe at bind time")

    def server_close(self):
        super().server_close()
        identity = self.socket_identity
        if identity is None:
            return
        try:
            info = os.lstat(self.socket_path)
        except FileNotFoundError:
            return
        if ((info.st_dev, info.st_ino, info.st_uid, info.st_gid) != identity
                or not stat.S_ISSOCK(info.st_mode)
                or info.st_nlink != 1):
            return
        os.unlink(self.socket_path)


def main() -> int:
    server = UnixMetricsServer()
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
