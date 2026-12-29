#!/usr/bin/env python3
"""Small versioned per-profile MCP enablement and ticket-store settings."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import stat
import sys


GUEST_SETTINGS_PATH = "/etc/opencode/little-mester-mcp.json"
MAX_SETTINGS_BYTES = 8192


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("MCP settings contain a duplicate field")
        result[key] = value
    return result


def validate_settings(value: object) -> dict:
    if type(value) is not dict or type(value.get("schema_version")) is not int:
        raise ValueError("MCP settings must be a versioned JSON object")
    if value["schema_version"] != 1 or type(value.get("enabled")) is not bool:
        raise ValueError("MCP settings have an unsupported schema or enabled value")
    if value["enabled"] is False:
        if set(value) != {"schema_version", "enabled"}:
            raise ValueError("disabled MCP settings cannot contain a ticket-store assignment")
        return {"schema_version": 1, "enabled": False}
    if set(value) != {"schema_version", "enabled", "ticket_store"}:
        raise ValueError("enabled MCP settings require exactly one ticket-store assignment")
    store = value.get("ticket_store")
    if (not isinstance(store, str) or not store.startswith("/")
            or "\0" in store or "\n" in store or "\r" in store
            or len(store.encode("utf-8", errors="strict")) > 4096):
        raise ValueError("enabled MCP ticket-store assignment must be an absolute path")
    path = pathlib.PurePosixPath(store)
    if str(path) != store or store == "/" or ".." in path.parts:
        raise ValueError("enabled MCP ticket-store assignment is not normalized")
    return {"schema_version": 1, "enabled": True, "ticket_store": store}


def encode_settings(*, enabled: bool, ticket_store: str | None = None) -> bytes:
    if type(enabled) is not bool:
        raise ValueError("MCP enabled setting must be a boolean")
    document: dict[str, object] = {"schema_version": 1, "enabled": enabled}
    if enabled:
        document["ticket_store"] = ticket_store
    elif ticket_store is not None:
        raise ValueError("disabled MCP settings cannot contain a ticket-store assignment")
    validated = validate_settings(document)
    return (json.dumps(validated, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def decode_settings(payload: bytes) -> dict:
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_SETTINGS_BYTES:
        raise ValueError("MCP settings file has an unsupported size")
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"),
                           object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, TypeError) as error:
        raise ValueError("MCP settings file is not valid UTF-8 JSON") from error
    return validate_settings(value)


def disabled_settings() -> dict:
    return {"schema_version": 1, "enabled": False}


def read_settings_file(path: pathlib.Path = pathlib.Path(GUEST_SETTINGS_PATH), *,
                       expected_uid: int | None = 0,
                       expected_mode: int | None = 0o644) -> dict:
    """Read one protected settings file without following a final symlink."""
    path = pathlib.Path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return disabled_settings()
    except OSError as error:
        raise ValueError("MCP settings file cannot be inspected safely") from error
    if (not stat.S_ISREG(before.st_mode)
            or (expected_uid is not None and before.st_uid != expected_uid)
            or (expected_mode is not None and stat.S_IMODE(before.st_mode) != expected_mode)
            or before.st_nlink != 1
            or not 1 <= before.st_size <= MAX_SETTINGS_BYTES):
        raise ValueError("MCP settings file has unsafe metadata")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError("MCP settings file cannot be opened safely") from error
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                or not stat.S_ISREG(opened.st_mode)
                or (expected_uid is not None and opened.st_uid != expected_uid)
                or (expected_mode is not None and stat.S_IMODE(opened.st_mode) != expected_mode)
                or opened.st_nlink != 1
                or opened.st_size != before.st_size):
            raise ValueError("MCP settings file changed while being opened")
        chunks = bytearray()
        while len(chunks) <= MAX_SETTINGS_BYTES:
            block = os.read(fd, min(4096, MAX_SETTINGS_BYTES + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        after = os.fstat(fd)
        if (len(chunks) != before.st_size
                or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
                or after.st_size != before.st_size):
            raise ValueError("MCP settings file changed while being read")
    except OSError as error:
        raise ValueError("MCP settings file cannot be read safely") from error
    finally:
        os.close(fd)
    return decode_settings(bytes(chunks))


def assigned_ticket_store(path: pathlib.Path = pathlib.Path(GUEST_SETTINGS_PATH), *,
                          expected_uid: int = 0, expected_mode: int = 0o644) -> str:
    settings = read_settings_file(path, expected_uid=expected_uid, expected_mode=expected_mode)
    if not settings["enabled"]:
        raise ValueError("native MCP is disabled for this profile")
    return settings["ticket_store"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ticket-store", action="store_true")
    args = parser.parse_args(argv)
    if not args.ticket_store:
        parser.error("only --ticket-store is supported")
    try:
        print(assigned_ticket_store())
        return 0
    except (OSError, ValueError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 78


if __name__ == "__main__":
    raise SystemExit(main())
