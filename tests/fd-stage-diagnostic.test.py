#!/usr/bin/env python3
"""Location-bearing import regression for the protected FD-stage helper."""

from __future__ import annotations

import importlib.util
import pathlib
import types
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parent.parent
DIAGNOSTIC_PATH = ROOT / "tools/diagnostics/fd-stage-diagnostic.py"
SPEC = importlib.util.spec_from_file_location("fd_stage_diagnostic", DIAGNOSTIC_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("FD-stage diagnostic module is unavailable")
DIAGNOSTIC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DIAGNOSTIC)


class ProtectedHelperImportTests(unittest.TestCase):
    def test_loaded_proc_scanner_has_location_and_uses_captured_source(self):
        source = (ROOT / "scripts/parent-readonly-safety-gate.py").read_bytes()
        with mock.patch.object(DIAGNOSTIC, "_protected_source", return_value=source) as read_source:
            helper = DIAGNOSTIC._load_exact_helper()

        read_source.assert_called_once_with(DIAGNOSTIC.EXPECTED_HELPER)
        self.assertEqual(helper["__file__"], str(DIAGNOSTIC.EXPECTED_HELPER))
        self.assertIn("_scan_proc_inode", helper)

        protected_paths = []

        def verify_helper(path):
            protected_paths.append(path)
            return path

        helper["_verify_protected_helper"] = verify_helper
        real_read_text = pathlib.Path.read_text

        def read_text(path, *args, **kwargs):
            if path == pathlib.Path("/proc/self/mountinfo"):
                return ("36 25 0:32 / /proc rw,nosuid,nodev,noexec,relatime "
                        "- proc proc rw")
            return real_read_text(path, *args, **kwargs)

        with (mock.patch.object(DIAGNOSTIC.os, "geteuid", return_value=0),
              mock.patch.object(DIAGNOSTIC.os, "readlink", return_value="namespace"),
              mock.patch.object(DIAGNOSTIC.os, "scandir",
                                return_value=[types.SimpleNamespace(name="1")]),
              mock.patch.object(DIAGNOSTIC.pathlib.Path, "read_text", autospec=True,
                                side_effect=read_text),
              self.assertRaisesRegex(helper["GateRefused"], "procfs_incomplete")):
            helper["_scan_proc_inode"](0, 1)

        self.assertEqual(protected_paths, [DIAGNOSTIC.EXPECTED_HELPER])


if __name__ == "__main__":
    unittest.main()
