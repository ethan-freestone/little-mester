#!/usr/bin/env python3
"""Unprivileged shared minimal-root contract tests (no mounts or devices)."""
import ast
import hashlib
import importlib.util
import json
import pathlib
import stat
import struct
import unittest
from types import SimpleNamespace
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("runtime_root_tests", SOURCE / "lib/vm/runtime-root.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def elf_with_interpreter(path="/lib64/ld-linux-x86-64.so.2"):
    raw_path = path.encode("ascii") + b"\0"
    offset = 120
    payload = bytearray(offset + len(raw_path))
    payload[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", payload, 16,
                     2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", payload, 64,
                     3, 0, offset, 0, 0, len(raw_path), len(raw_path), 1)
    payload[offset:] = raw_path
    return bytes(payload)


class RuntimeRootTests(unittest.TestCase):
    def setUp(self):
        self.entries = [{"path": path, "type": "directory", "mode": 0o555}
                        for path in ("/dev", "/etc", "/lib64", "/proc", "/run", "/tmp",
                                     "/usr", "/usr/bin", "/workspace", "/run/profile")]
        self.payloads = {verifier.RECIPE: (SOURCE / "lib/vm/profile-virtiofs-root.json").read_bytes()}
        files = {"/usr/bin/virtiofsd": elf_with_interpreter(),
                 "/lib64/ld-linux-x86-64.so.2": b"test loader bytes"}
        for path, payload in files.items():
            self.payloads[verifier.ROOT / path[1:]] = payload
            self.entries.append({"path": path, "type": "file", "mode": 0o555,
                                 "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
        self.entries.append({"path": "/dev/null", "type": "character-device", "mode": 0o666,
                             "major": 1, "minor": 3})

    def verify(self, *, legacy=False):
        recipe_sha256 = (verifier.LEGACY_RECIPE_SHA256 if legacy
                         else verifier.RECIPE_SHA256)
        entries = list(self.entries)
        payloads = dict(self.payloads)
        if legacy:
            for path in ("/usr/bin/newuidmap", "/usr/bin/newgidmap"):
                payload = path.encode()
                payloads[verifier.ROOT / path[1:]] = payload
                entries.append({"path": path, "type": "file", "mode": 0o555,
                                "size": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest()})
        manifest = {"schema_version": 1, "recipe_sha256": recipe_sha256,
                    "entries": entries}
        payloads[verifier.ROOT / "manifest.json"] = json.dumps(manifest).encode()
        rows = {verifier.ROOT / row["path"][1:]: row for row in entries}
        def info(path):
            row = rows.get(pathlib.Path(path), {"type": "directory", "mode": 0o555})
            kind = {"directory": stat.S_IFDIR, "file": stat.S_IFREG,
                    "character-device": stat.S_IFCHR}[row["type"]]
            return SimpleNamespace(st_mode=kind | row["mode"], st_uid=0, st_gid=0,
                                   st_size=row.get("size", 0), st_rdev=verifier.os.makedev(1, 3))
        tree = {}
        for path, row in rows.items():
            directories, files = tree.setdefault(path.parent, ([], []))
            (directories if row["type"] == "directory" else files).append(path.name)
        walk = [(str(path), dirs, files) for path, (dirs, files) in tree.items()]
        with (mock.patch.object(verifier, "_read", side_effect=lambda path, *_: payloads[path]),
              mock.patch.object(verifier.os, "lstat", side_effect=info),
              mock.patch.object(verifier.os, "walk", return_value=walk)):
            verifier.verify()

    def test_fresh_shared_root_needs_no_owner_helper(self):
        self.verify()

    def test_legacy_helper_containing_root_remains_verifiable(self):
        self.verify(legacy=True)

    def test_modified_recipe_or_file_and_missing_paths_are_refused(self):
        recipe = self.payloads[verifier.RECIPE]
        self.payloads[verifier.RECIPE] += b" "
        with self.assertRaisesRegex(RuntimeError, "recipe"):
            self.verify()
        self.payloads[verifier.RECIPE] = recipe
        executable = verifier.ROOT / "usr/bin/virtiofsd"
        original = self.payloads[executable]
        self.payloads[executable] = b"tampered"
        with self.assertRaises(RuntimeError):
            self.verify()
        self.payloads[executable] = original
        self.entries = [row for row in self.entries if row["path"] != "/run/profile"]
        with self.assertRaisesRegex(RuntimeError, "directory"):
            self.verify()

    def test_pinned_virtiofsd_probe_chroots_then_execs_only_fixed_version_command(self):
        result = __import__("subprocess").CompletedProcess(
            ["/usr/bin/virtiofsd", "--version"], 0, "virtiofsd 1.13.2\n", "")
        with (mock.patch.object(verifier.os, "chroot") as chroot,
              mock.patch.object(verifier.os, "chdir") as chdir,
              mock.patch.object(verifier.subprocess, "run", return_value=result) as run):
            observed = verifier.probe_virtiofsd(verifier.ROOT)
            self.assertIs(observed, result)
            preexec = run.call_args.kwargs["preexec_fn"]
            preexec()
        chroot.assert_called_once_with(verifier.ROOT)
        chdir.assert_called_once_with("/")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["/usr/bin/virtiofsd", "--version"])
        self.assertEqual(run.call_args.kwargs["env"], {
            "PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
        with mock.patch.object(verifier, "probe_virtiofsd", return_value=result):
            self.assertEqual(verifier.main(["probe-virtiofsd"]), 0)
        self.assertEqual(verifier.main(["probe-virtiofsd", "/tmp/other-root"]), 64)

    def test_shared_verifier_owns_version_validation_after_integrity_check(self):
        supported = __import__("subprocess").CompletedProcess(
            ["/usr/bin/virtiofsd", "--version"], 0, "virtiofsd 1.15.0\n", "")
        with (mock.patch.object(verifier, "verify") as verify,
              mock.patch.object(verifier, "probe_virtiofsd", return_value=supported) as probe):
            self.assertEqual(verifier.verify_runtime("root", "recipe"), "virtiofsd 1.15.0")
        verify.assert_called_once_with("root", "recipe")
        probe.assert_called_once_with("root")
        for result in (
                __import__("subprocess").CompletedProcess([], 0, "virtiofsd 1.14.0\n", ""),
                __import__("subprocess").CompletedProcess([], 1, "virtiofsd 1.15.0\n", "")):
            with (self.subTest(result=result),
                  mock.patch.object(verifier, "verify"),
                  mock.patch.object(verifier, "probe_virtiofsd", return_value=result),
                  self.assertRaisesRegex(RuntimeError, "loader/interface")):
                verifier.verify_runtime("root", "recipe")

    def test_shared_verifier_does_not_probe_unverified_inventory(self):
        with (mock.patch.object(verifier, "verify", side_effect=RuntimeError("bad inventory")),
              mock.patch.object(verifier, "probe_virtiofsd") as probe,
              self.assertRaisesRegex(RuntimeError, "bad inventory")):
            verifier.verify_runtime("root", "recipe")
        probe.assert_not_called()

    def test_profile_control_transaction_publishes_runtime_root_before_verification(self):
        installer = ast.parse((SOURCE / "tools/vm-system-install").read_text())
        bundle = next(node.value for node in installer.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name)
                              and target.id == "PROFILE_CONTROL_BUNDLE_FILES"
                              for target in node.targets))
        sources = {
            ast.literal_eval(key): value
            for key, value in zip(bundle.keys, bundle.values, strict=True)
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }
        for path, symbol in (
                ("lib/vm/runtime-root.py", "PROFILE_RUNTIME_ROOT_VERIFIER"),
                ("lib/vm/profile-virtiofs-root.json", "PROFILE_VIRTIOFS_ROOT_RECIPE")):
            target, mode = sources[path].elts
            self.assertEqual(ast.unparse(target), symbol)
            self.assertEqual(ast.literal_eval(mode), 0o644)
        resume = next(node for node in installer.body if isinstance(node, ast.FunctionDef)
                      and node.name == "_resume_profile_control_transaction")
        builds = [node.lineno for node in ast.walk(resume) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name)
                  and node.func.id == "_install_profile_virtiofs_root"]
        self.assertEqual(len(builds), 1)
        verifies = [node.lineno for node in ast.walk(resume) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "_verify_profile_control_transaction"]
        self.assertEqual(len(verifies), 1)
        self.assertLess(builds[0], verifies[0])
        workspace = (SOURCE / "lib/vm/system-vm-workspace.py").read_text()
        body = workspace.split("def _verify_runtime_root()", 1)[1].split("\ndef ", 1)[0]
        self.assertIn('"/usr/lib/little-mester-vm/runtime-root.py"', body)
        self.assertNotIn("/usr/libexec/little-mester-vm/profile-control", body)


if __name__ == "__main__":
    unittest.main()
