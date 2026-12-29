#!/usr/bin/env python3
"""Compose Little Mester's CLI defaults without overriding native user keybinds."""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import sys


CONFIG_PATH = pathlib.Path("/home/mester/.config/opencode/cli.json")
MCP_SETTINGS_PATH = pathlib.Path("/etc/opencode/little-mester-mcp.json")
EXIT_PLUGIN = "/etc/opencode/plugins/little-mester-exit-confirm"
METRICS_PLUGIN = "/etc/opencode/plugins/little-mester-host-metrics-tui"
LOGO_PLUGIN = "/etc/opencode/plugins/little-mester-logo"
MCP_LAUNCHER = "/usr/local/libexec/lm-mcp-server"
MCP_WORKING_DIRECTORY = "/usr/local/libexec"


def _settings_module():
    path = pathlib.Path(__file__).with_name("mcp-profile-settings.py")
    spec = importlib.util.spec_from_file_location("lm_mcp_profile_settings", path)
    if spec is None or spec.loader is None:
        raise ValueError("native MCP settings policy is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_mcp_settings(path: pathlib.Path, *, trusted: bool) -> dict:
    settings = _settings_module()
    return settings.read_settings_file(
        path,
        expected_uid=0 if trusted else None,
        expected_mode=0o644 if trusted else None,
    )


def build_cli_config(*, user_config: pathlib.Path = CONFIG_PATH,
                     host_metrics: bool = False) -> dict:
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
    # This is an OpenCode CLI overlay. MCP registration belongs in the server
    # config channel and is composed separately below.
    # Leave mouse unset so OpenCode's native default keeps mouse-driven TUI
    # interactions enabled. Users can still set native mouse true or false in
    # cli.json; this overlay must not override either choice.
    return config


def build_server_config(*, mcp_settings_path: pathlib.Path = MCP_SETTINGS_PATH,
                        trusted_mcp_settings: bool | None = None) -> dict:
    trusted = (mcp_settings_path == MCP_SETTINGS_PATH
               if trusted_mcp_settings is None else trusted_mcp_settings)
    mcp_settings = _read_mcp_settings(mcp_settings_path, trusted=trusted)
    server = {
        "type": "local",
        "command": [MCP_LAUNCHER],
        "cwd": MCP_WORKING_DIRECTORY,
        # OpenCode v2 uses `disabled` to suppress connection attempts. An
        # `enabled` field is not part of its server config and is ignored.
        "disabled": not mcp_settings["enabled"],
    }
    config: dict = {}
    config["mcp"] = {
        "servers": {
            "little-mester": server,
        },
    }
    return config


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host-metrics", action="store_true")
    parser.add_argument("--server-config", action="store_true")
    args = parser.parse_args()
    try:
        if args.server_config and args.host_metrics:
            raise ValueError("--host-metrics cannot be combined with --server-config")
        config = (build_server_config() if args.server_config
                  else build_cli_config(host_metrics=args.host_metrics))
        print(json.dumps(config, separators=(",", ":")))
        return 0
    except ValueError as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
