#!/usr/bin/env python3
"""Contracts for the managed OpenCode logo plugin and guest profile assets."""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import sys
import unittest
import xml.etree.ElementTree as ET


ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


contract = load("branding_session_contract", ROOT / "lib/vm/parent-session-contract.py")
compatibility = load("branding_guest_compatibility", ROOT / "lib/vm/guest-compatibility.py")
profile_control = load("branding_profile_control", ROOT / "lib/vm/profile-control.py")


class BrandingTests(unittest.TestCase):
    def test_readme_uses_the_unchanged_adaptive_owner_svg_once(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(readme.count('src="agent/branding/little-mester.svg"'), 1)
        self.assertNotIn("▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔  Made in Sheffield", readme)
        svg_path = ROOT / "agent/branding/little-mester.svg"
        svg_bytes = svg_path.read_bytes()
        self.assertEqual(hashlib.sha256(svg_bytes).hexdigest(),
                         "033304675ab2e7aef6dca1958dd680072ff12d71363b976572f60d932e40c1be")
        svg = ET.fromstring(svg_bytes)
        self.assertEqual(svg.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("prefers-color-scheme: dark", svg.findtext(
            "{http://www.w3.org/2000/svg}style", default=""))
        self.assertIsNotNone(svg.find("{http://www.w3.org/2000/svg}metadata/"
                                     "{http://c2pa.org/manifest}manifest"))

    def test_single_managed_plugin_has_safe_layout_and_terminal_fallbacks(self):
        self.assertFalse((ROOT / "agent/opencode/plugins/little-mester-logo.tsx").exists())
        self.assertFalse((ROOT / "agent/opencode/little-mester-logo.txt").exists())
        legacy_logo_link = ROOT / "agent/opencode/plugins/little-mester-logo.txt"
        self.assertFalse(legacy_logo_link.exists())
        self.assertFalse(legacy_logo_link.is_symlink())
        plugin = (ROOT / "agent/opencode/plugins/little-mester-logo/tui.tsx").read_text(
            encoding="utf-8")
        for expected in (
                'id: "little-mester.logo"',
                'prepend: "home.footer"',
                'const LIGHTS = "#fab283"',
                'options.place === "footer"',
                'options.lights ?? LIGHTS',
                'const TONES: Record<"dark" | "light"',
                'props.context.themeMode',
                "size().width >= COLS + 4",
                'size().height >= 24',
                "findLogo(here.parent",
                "fallback={<Logo context={props.context} />}",
                "if (fits()) showStock(false)",
                "else showStock(true)",
                "<Portal mount={mount}>",
                "onCleanup(() => showStock(true))",
                "<ErrorBoundary fallback={() => null}>",
                "catch {\n      return undefined",
                "Made in Sheffield",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, plugin)

    def test_protected_contract_and_guest_inventory_pin_the_same_logo_bytes(self):
        source = ROOT / "agent/opencode/plugins/little-mester-logo"
        protected = {
            "/etc/opencode/plugins/little-mester-logo/package.json":
                (source / "package.json").read_bytes(),
            "/etc/opencode/plugins/little-mester-logo/tui.tsx":
                (source / "tui.tsx").read_bytes(),
        }
        self.assertEqual(contract.LOGO_PLUGIN_ASSETS, protected)
        self.assertIn("/etc/opencode/plugins/little-mester-logo",
                      (ROOT / "lib/vm/opencode-cli-config.py").read_text(encoding="utf-8"))

        source_paths = (
            "agent/opencode/plugins/little-mester-logo/package.json",
            "agent/opencode/plugins/little-mester-logo/tui.tsx",
        )
        guest_paths = (
            "/etc/opencode/plugins/little-mester-logo/package.json",
            "/etc/opencode/plugins/little-mester-logo/tui.tsx",
        )
        for path in source_paths:
            self.assertIn(path, profile_control.PROFILE_RUNTIME_FILES)
        for path in guest_paths:
            self.assertIn(path, profile_control.PROFILE_UPDATABLE_GUEST_ASSETS)
            self.assertIn(path, profile_control.PROFILE_OPTIONAL_OLD_GUEST_ASSETS)

        for workspace in ("/workspace", "/home/mester/workspace"):
            inventory = compatibility.expected_inventory(workspace)
            for path, payload in protected.items():
                with self.subTest(workspace=workspace, path=path):
                    self.assertEqual(inventory[path], {
                        "kind": "file",
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "mode": 0o644,
                        "uid": 0,
                        "gid": 0,
                    })

    def test_pinned_opencode_pty_regression_checks_rendered_logo_with_other_plugin(self):
        verifier = (ROOT / "scripts/verify-exit-confirm.py").read_text(encoding="utf-8")
        self.assertIn("cli_config[\"plugins\"] = [PLUGIN, LOGO_PLUGIN]", verifier)
        self.assertIn('LOGO_TEXT = "Made in Sheffield"', verifier)
        self.assertIn("self.wait_for_text(LOGO_TEXT, timeout=10)", verifier)


if __name__ == "__main__":
    unittest.main()
