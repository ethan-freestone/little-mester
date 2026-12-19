#!/usr/bin/python3
"""Static owner CLI stub for public command-line boundary tests."""

from __future__ import annotations

import json
import os
import sys


def main(arguments: list[str]) -> int:
    if arguments == ["--prepare-dependencies", "production"]:
        print("Host prerequisites (production): PASS")
    capture = os.environ.get("CAPTURE_PATH")
    if capture:
        with open(capture, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(arguments) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
