#!/usr/bin/env python3
"""Native CLI defaults preserve user-owned keybindings."""

import importlib.util
import json
import pathlib
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "opencode_cli_config", ROOT / "lib/vm/opencode-cli-config.py")
config_helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(config_helper)


class OpenCodeCliConfigTests(unittest.TestCase):
    def test_suspend_is_disabled_by_default_without_changing_protected_bindings(self):
        config = config_helper.build_cli_config(user_config=pathlib.Path("/missing/cli.json"))
        self.assertEqual(config["keybinds"], {
            "app.exit": "none", "prompt.clear": "none", "terminal.suspend": "none"})
        self.assertNotIn("mouse", config)
        self.assertEqual(config["plugins"], [config_helper.EXIT_PLUGIN, config_helper.LOGO_PLUGIN])

    def test_explicit_native_suspend_binding_remains_user_overridable(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "cli.json"
            path.write_text(json.dumps({
                "theme": {"name": "dark"},
                "mouse": True,
                "keybinds": {"terminal.suspend": "ctrl+z", "session_new": "ctrl+n"},
            }), encoding="utf-8")
            config = config_helper.build_cli_config(user_config=path, host_metrics=True)
        self.assertNotIn("terminal.suspend", config["keybinds"])
        self.assertNotIn("mouse", config)
        self.assertNotIn("session_new", config["keybinds"])
        self.assertEqual(config["keybinds"]["app.exit"], "none")
        self.assertEqual(config["plugins"], [config_helper.EXIT_PLUGIN,
                                               config_helper.LOGO_PLUGIN,
                                               config_helper.METRICS_PLUGIN])

    def test_explicit_mouse_false_is_also_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "cli.json"
            path.write_text('{"mouse":false}', encoding="utf-8")
            config = config_helper.build_cli_config(user_config=path)
        self.assertNotIn("mouse", config)

    def test_invalid_mouse_type_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "cli.json"
            path.write_text('{"mouse":"false"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                config_helper.build_cli_config(user_config=path)

    def test_malformed_user_config_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "cli.json"
            path.write_text("not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                config_helper.build_cli_config(user_config=path)


if __name__ == "__main__":
    unittest.main()
