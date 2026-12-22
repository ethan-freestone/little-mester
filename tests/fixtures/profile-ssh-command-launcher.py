#!/usr/bin/python3
"""Static local PTY launcher for the public profile SSH regression."""

from __future__ import annotations

import json
import os
import sys


def main() -> None:
    argument_path = os.environ.get("PROFILE_SSH_FIXTURE_ARGS")
    if not argument_path:
        raise RuntimeError("SSH fixture argv file is unavailable")
    with open(argument_path, encoding="utf-8") as stream:
        argv = json.load(stream)
    if not isinstance(argv, list) or not argv or any(not isinstance(value, str) for value in argv):
        raise RuntimeError("SSH fixture argv file is malformed")
    command = os.environ.get("PROFILE_SSH_FIXTURE_COMMAND")
    if command:
        argv.append(command)
    os.execv(argv[0], argv)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"profile SSH fixture launcher: {error}", file=sys.stderr)
        raise SystemExit(1)
