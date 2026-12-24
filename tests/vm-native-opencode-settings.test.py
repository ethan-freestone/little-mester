#!/usr/bin/env python3
"""Protected launch contract for native, profile-local OpenCode settings."""

import importlib.util
import json
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACT_PATH = ROOT / "lib/vm/parent-session-contract.py"
SPEC = importlib.util.spec_from_file_location("native_opencode_session_contract", CONTRACT_PATH)
contract = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(contract)


class NativeOpenCodeSettingsContractTests(unittest.TestCase):
    def test_tui_uses_user_xdg_config_and_keeps_protected_inline_integration(self):
        runner = contract.OPENCODE_RUNNER.decode("utf-8")

        self.assertIn("export XDG_CONFIG_HOME=/home/mester/.config", runner)
        self.assertNotIn("XDG_CONFIG_HOME=/etc", runner)
        self.assertIn("OPENCODE_CONFIG=/etc/opencode/opencode.json", runner)
        self.assertIn("OPENCODE_DISABLE_PROJECT_CONFIG=1", runner)
        self.assertIn("little-mester-host-metrics-tui", runner)
        self.assertIn("lm-opencode-cli-config.py", runner)
        self.assertNotIn("lm-guest-opencode-preferences.py", runner)
        self.assertNotIn("LM_OPENCODE_MODEL", runner)

    def test_provision_keeps_root_config_and_plugins_without_legacy_preferences(self):
        data = contract.parent_cloud_init_data(
            host_private="private-key\n",
            host_public="ssh-ed25519 AAAA host\n",
            control_public="ssh-ed25519 AAAA control\n",
        )
        files = {item["path"]: item for item in data["write_files"]}

        self.assertIn("/etc/opencode/opencode.json", files)
        self.assertIn("/etc/opencode/plugins/little-mester-exit-confirm/tui.tsx", files)
        self.assertNotIn("/etc/opencode/opencode-model.json", files)
        self.assertNotIn("/usr/local/libexec/lm-guest-opencode-preferences.py", files)

        profile = files["/etc/profile.d/little-mester-opencode.sh"]["content"]
        self.assertIn("lm-opencode-cli-config.py", profile)
        helper = files["/usr/local/libexec/lm-opencode-cli-config.py"]["content"]
        self.assertIn('"terminal_suspend" not in user_keybinds', helper)


if __name__ == "__main__":
    unittest.main()
