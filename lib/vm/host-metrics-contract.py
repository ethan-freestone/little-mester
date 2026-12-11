#!/usr/bin/env python3
"""Fixed guest-side transport and schema checks for the host metrics API."""

from __future__ import annotations

import http.client
import json
import re
import sys
import urllib.request

METRICS_URL = "http://10.0.2.100:19532/metrics"
HISTORY_URL = "http://10.0.2.100:19532/history?n=60"
METRICS_HOST = "10.0.2.100"
METRICS_PORT = 19532
METRICS_READ_LIMIT = 16_384
HISTORY_READ_LIMIT = 32_768
HISTORY_ROW_LIMIT = 60
REQUEST_TIMEOUT_SECONDS = 3
RUN_ID_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
AVAILABILITY_KEYS = frozenset(("cpu", "memory", "gpus", "temperatures"))
AVAILABILITY_VALUES = frozenset((
    "available", "unsupported", "no_device", "no_sensors", "timeout",
    "permission_denied", "collector_failed", "malformed",
))
METRICS_KEYS = frozenset((
    "source", "run_id", "sequence", "timestamp", "cpu", "memory", "gpu",
    "availability", "temperatures",
))
HISTORY_KEYS = frozenset((
    "run_id", "sequence", "timestamp", "gpu_util", "vram_pct", "gpu_temp",
    "availability",
))


class HostMetricsContractError(RuntimeError):
    """The guest did not receive the fixed host metrics API contract."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise HostMetricsContractError(message)


def _read_bounded(response, maximum: int, label: str) -> bytes:
    body = response.read(maximum + 1)
    _require(isinstance(body, bytes), f"{label} response body is not bytes")
    _require(len(body) <= maximum, f"{label} response exceeded its size limit")
    return body


def _decode_json(body: bytes, label: str):
    try:
        return json.loads(body)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise HostMetricsContractError(f"{label} response is not valid JSON") from error


def _availability(value, label: str) -> dict:
    _require(isinstance(value, dict) and set(value) == AVAILABILITY_KEYS,
             f"{label} availability schema is invalid")
    _require(all(isinstance(status, str) and status in AVAILABILITY_VALUES
                 for status in value.values()),
             f"{label} availability status is invalid")
    return value


def _validate_metrics(payload) -> dict:
    _require(isinstance(payload, dict) and set(payload) == METRICS_KEYS,
             "metrics schema is invalid")
    _require(payload["source"] == "host", "metrics source is not host")
    _require(isinstance(payload["gpu"], list), "metrics GPU field is not a list")
    run_id = payload["run_id"]
    _require(isinstance(run_id, str) and RUN_ID_PATTERN.fullmatch(run_id) is not None,
             "metrics run ID is invalid")
    sequence = payload["sequence"]
    _require(type(sequence) is int and 1 <= sequence <= 2**63 - 1,
             "metrics sequence is invalid")

    availability = _availability(payload["availability"], "metrics")
    for category, field in (("cpu", "cpu"), ("memory", "memory"),
                            ("temperatures", "temperatures")):
        _require(availability[category] == "available" or payload[field] is None,
                 f"unavailable metrics {field} value is not null")
    _require(availability["gpus"] == "available" or payload["gpu"] == [],
             "unavailable metrics GPUs are not empty")

    return payload


def _validate_history(rows, run_id: str, sequence: int) -> None:
    _require(isinstance(rows, list) and len(rows) <= HISTORY_ROW_LIMIT,
             "history response is not a bounded list")
    seen: set[tuple[str, int]] = set()
    for row in rows:
        _require(isinstance(row, dict) and set(row) == HISTORY_KEYS,
                 "history row schema is invalid")
        row_run_id = row["run_id"]
        _require(isinstance(row_run_id, str)
                 and RUN_ID_PATTERN.fullmatch(row_run_id) is not None
                 and row_run_id == run_id,
                 "history row belongs to a different run")
        row_sequence = row["sequence"]
        _require(type(row_sequence) is int and 0 < row_sequence <= sequence,
                 "history row sequence is invalid")
        availability = _availability(row["availability"], "history")
        key = (row_run_id, row_sequence)
        _require(key not in seen, "history contains a duplicate sequence")
        seen.add(key)
        if availability["gpus"] != "available":
            _require(all(row[field] is None
                         for field in ("gpu_util", "vram_pct", "gpu_temp")),
                     "unavailable history GPU values are not null")


def verify_host_metrics_contract() -> None:
    """Request and validate the fixed metrics/history endpoints and POST gate."""
    metrics_response = urllib.request.urlopen(
        METRICS_URL, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        metrics_body = _read_bounded(
            metrics_response, METRICS_READ_LIMIT, "metrics")
        headers = metrics_response.headers
        _require(headers.get("Cache-Control") == "no-store",
                 "metrics Cache-Control header is invalid")
        _require(headers.get("Content-Length") == str(len(metrics_body)),
                 "metrics Content-Length header is invalid")
        metrics = _validate_metrics(_decode_json(metrics_body, "metrics"))
    finally:
        metrics_response.close()

    history_response = urllib.request.urlopen(
        HISTORY_URL, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        history_body = _read_bounded(
            history_response, HISTORY_READ_LIMIT, "history")
        _require(history_response.headers.get("Cache-Control") == "no-store",
                 "history Cache-Control header is invalid")
        _validate_history(
            _decode_json(history_body, "history"),
            metrics["run_id"], metrics["sequence"])
    finally:
        history_response.close()

    connection = http.client.HTTPConnection(
        METRICS_HOST, METRICS_PORT, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        connection.request("POST", "/metrics")
        response = connection.getresponse()
        _require(response.status == 405,
                 "metrics POST did not return HTTP 405")
    finally:
        connection.close()


def main(arguments: list[str] | None = None) -> int:
    if arguments is None:
        arguments = sys.argv[1:]
    if arguments:
        print("usage: mester-vm-host-metrics-contract.py", file=sys.stderr)
        return 2
    try:
        verify_host_metrics_contract()
    except (HostMetricsContractError, http.client.HTTPException,
            OSError, TypeError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
