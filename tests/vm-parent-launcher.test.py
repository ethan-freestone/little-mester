#!/usr/bin/env python3
"""Offline parent-up orchestration tests; all host executables are faked."""

import contextlib
import importlib.util
import io
import pathlib
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("parent_launcher", ROOT / "lib/vm/parent-launcher.py")
parent_launcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(parent_launcher)
STATE_SPEC = importlib.util.spec_from_file_location("parent_state", ROOT / "lib/vm/parent-state.py")
parent_state = importlib.util.module_from_spec(STATE_SPEC)
STATE_SPEC.loader.exec_module(parent_state)


class ParentLauncherTests(unittest.TestCase):
    def test_disabled_launch_gate_refuses_before_loading_or_tool_discovery(self):
        with (mock.patch.object(parent_launcher, "PARENT_LAUNCH_ENABLED", False),
              mock.patch.object(parent_launcher, "_load",
                                side_effect=AssertionError("must not load")),
              mock.patch.object(parent_launcher, "_free_loopback_port",
                                side_effect=AssertionError("must not allocate")),
              mock.patch.object(parent_launcher, "_spawn_supervisor",
                                side_effect=AssertionError("must not spawn"))):
            with self.assertRaisesRegex(parent_launcher.Refused, "disabled"):
                parent_launcher.up()

    def test_direct_parent_launcher_entrypoint_refuses_without_lifecycle_dispatch(self):
        with (mock.patch.object(parent_launcher, "_load",
                                side_effect=AssertionError("must not load")),
              mock.patch.object(parent_launcher, "_free_loopback_port",
                                side_effect=AssertionError("must not allocate")),
              mock.patch.object(parent_launcher, "_spawn_supervisor",
                                side_effect=AssertionError("must not spawn")),
              contextlib.redirect_stderr(io.StringIO()) as error):
            self.assertEqual(parent_launcher.main(), 2)
        self.assertIn("parent lifecycle entrypoint is retired", error.getvalue())


if __name__ == "__main__":
    unittest.main()
