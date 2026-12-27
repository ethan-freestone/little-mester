#!/usr/bin/env python3
"""Compose Little Mester's CLI defaults without overriding native user keybinds."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys


CONFIG_PATH = pathlib.Path("/home/mester/.config/opencode/cli.json")
EXIT_PLUGIN = "/etc/opencode/plugins/little-mester-exit-confirm"
METRICS_PLUGIN = "/etc/opencode/plugins/little-mester-host-metrics-tui"
LOGO_PLUGIN = "/etc/opencode/plugins/little-mester-logo"


def build_cli_config(*, user_config: pathlib.Path = CONFIG_PATH, host_metrics: bool = False) -> dict:
    try:
        if user_config.stat().st_size > 1_048_576:
            raise ValueError("native OpenCode CLI config exceeds the supported size")
        user = json.loads(user_config.read_text(encoding="utf-8"))
    except FileNotFoundError:
        user = {}
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("native OpenCode CLI config cannot be inspected safely") from error

    if not isinstance(user, dict):
        raise ValueError("native OpenCode CLI config must be a JSON object")
    if "mouse" in user and not isinstance(user["mouse"], bool):
        raise ValueError("native OpenCode CLI mouse setting must be a boolean")
    user_keybinds = user.get("keybinds", {})
    if not isinstance(user_keybinds, dict):
        raise ValueError("native OpenCode CLI keybinds must be a JSON object")

    keybinds = {"app.exit": "none", "prompt.clear": "none"}
    # This is an overridable usability default, not protected policy. Leave the
    # key out of the environment overlay whenever the native user file defines it.
    if "terminal.suspend" not in user_keybinds:
        keybinds["terminal.suspend"] = "none"

    config = {
        "plugins": [EXIT_PLUGIN, LOGO_PLUGIN, *([METRICS_PLUGIN] if host_metrics else [])],
        "keybinds": keybinds,
    }
    # Leave mouse unset so OpenCode's native default keeps mouse-driven TUI
    # interactions enabled. Users can still set native mouse true or false in
    # cli.json; this overlay must not override either choice.
    return config


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host-metrics", action="store_true")
    args = parser.parse_args()
    try:
        print(json.dumps(build_cli_config(host_metrics=args.host_metrics), separators=(",", ":")))
        return 0
    except ValueError as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
