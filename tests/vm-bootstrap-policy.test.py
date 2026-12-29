import importlib.util
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parent.parent
LAB_VM = ROOT / "lab-vm"
POLICY_PATH = ROOT / "lib/vm/executable-policy.py"
SPEC = importlib.util.spec_from_file_location("bootstrap_executable_policy", POLICY_PATH)
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
VALIDATE_BOOTSTRAP_EXECUTABLE = POLICY.validate_executable


class BootstrapPolicyTests(unittest.TestCase):
    def test_lab_vm_calls_the_fixed_installation_policy_entrypoint(self):
        source = LAB_VM.read_text(encoding="utf-8")
        self.assertIn('policy_path="$script_dir/lib/vm/executable-policy.py"', source)
        self.assertIn('trusted_policy_file "$policy_path"', source)
        self.assertIn('/usr/bin/python3 -I "$policy_path"', source)
        self.assertIn('validate-host-installation "$script_path"', source)
        self.assertNotIn("<<'PY'", source)

    def test_lab_vm_refuses_an_untrusted_policy_path_before_python_loads_it(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-untrusted-") as temporary:
            root = pathlib.Path(temporary)
            entry = root / "lab-vm"
            entry.write_bytes(LAB_VM.read_bytes())
            entry.chmod(0o755)
            policy = root / "lib/vm/executable-policy.py"
            policy.parent.mkdir(parents=True)
            # Invalid Python makes any accidental pre-check load unmistakable.
            policy.write_bytes(b"\0")
            policy.chmod(0o644)

            result = subprocess.run(
                [str(entry), "preflight"], capture_output=True, text=True, timeout=10)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("policy path is not trusted before execution", result.stderr)
        self.assertNotIn("SyntaxError", result.stderr)

    def test_fixed_inventory_keeps_required_callbacks_and_guest_contract(self):
        self.assertIn("lib/vm/callback-listener.py",
                      POLICY.HOST_INSTALLATION_DEPENDENCIES)
        self.assertIn("lib/vm/host-metrics-contract.py",
                      POLICY.HOST_INSTALLATION_DEPENDENCIES)

    @staticmethod
    def _make_installation(root):
        entry = root / "lab-vm"
        entry.write_text("#!/bin/bash\n", encoding="utf-8")
        entry.chmod(0o755)
        for relative in POLICY.HOST_INSTALLATION_DEPENDENCIES:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            for directory in path.parents:
                if directory == root:
                    break
                directory.chmod(0o755)
            path.write_text("protected fixture\n", encoding="utf-8")
            path.chmod(0o644)
        return entry

    def _validate(self, path, *, uid_overrides=None, mode_overrides=None):
        uid_overrides = uid_overrides or {}
        mode_overrides = mode_overrides or {}
        real_lstat = os.lstat
        def synthetic_lstat(candidate):
            candidate = pathlib.Path(candidate)
            info = real_lstat(candidate)
            mode = mode_overrides.get(candidate, info.st_mode)
            if candidate == pathlib.Path("/tmp"):
                # Model the protected system directory rather than /tmp's real
                # host-specific mode; all files and links remain real fixtures.
                mode &= ~(stat.S_IWGRP | stat.S_IWOTH)
            return SimpleNamespace(
                st_mode=mode,
                st_uid=uid_overrides.get(candidate, 0),
            )

        with mock.patch.object(os, "lstat", side_effect=synthetic_lstat):
            try:
                VALIDATE_BOOTSTRAP_EXECUTABLE(str(path))
            except ValueError as error:
                return str(error)
        return None

    def _validate_installation(self, entry, *, uid_overrides=None, mode_overrides=None):
        uid_overrides = uid_overrides or {}
        mode_overrides = mode_overrides or {}
        real_lstat = os.lstat

        def synthetic_lstat(candidate):
            candidate = pathlib.Path(candidate)
            info = real_lstat(candidate)
            mode = mode_overrides.get(candidate, info.st_mode)
            if candidate == pathlib.Path("/tmp"):
                mode &= ~(stat.S_IWGRP | stat.S_IWOTH)
            return SimpleNamespace(
                st_mode=mode,
                st_uid=uid_overrides.get(candidate, 0),
            )

        with mock.patch.object(os, "lstat", side_effect=synthetic_lstat):
            return POLICY.validate_host_installation(str(entry))

    def test_protected_host_installation_returns_root_and_checks_bootstrap_tools(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-installation-") as temporary:
            root = pathlib.Path(temporary)
            entry = self._make_installation(root)
            with mock.patch.object(POLICY, "validate_executable") as validate_tool:
                self.assertEqual(self._validate_installation(entry), root)
            self.assertEqual(
                validate_tool.call_args_list,
                [mock.call(path) for path in POLICY.BOOTSTRAP_EXECUTABLES])

    def test_installation_rejects_lexical_parent_traversal_and_unowned_root_files(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-installation-") as temporary:
            root = pathlib.Path(temporary)
            entry = self._make_installation(root)
            traversal = entry.parent / ".." / entry.name
            with self.assertRaisesRegex(
                    POLICY.UntrustedHostInstallation, "parent traversal"):
                POLICY.validate_host_installation(str(traversal))

            with self.assertRaisesRegex(
                    POLICY.UntrustedHostInstallation, "root-owned"):
                self._validate_installation(entry, uid_overrides={entry: 1000})

    def test_installation_rejects_a_group_writable_installation_root(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-installation-") as temporary:
            root = pathlib.Path(temporary)
            entry = self._make_installation(root)
            writable_mode = os.lstat(root).st_mode | stat.S_IWGRP
            with self.assertRaisesRegex(
                    POLICY.UntrustedHostInstallation, "not group/world writable"):
                self._validate_installation(entry, mode_overrides={root: writable_mode})

    def test_installation_rejects_incomplete_and_symlinked_dependency_paths(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-installation-") as temporary:
            root = pathlib.Path(temporary)
            entry = self._make_installation(root)
            missing = root / "lib/vm/callback-listener.py"
            missing.unlink()
            with self.assertRaisesRegex(
                    POLICY.UntrustedHostInstallation, "incomplete protected host installation"):
                self._validate_installation(entry)

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-installation-") as temporary:
            root = pathlib.Path(temporary)
            entry = self._make_installation(root)
            library = root / "lib"
            moved = root / "lib-protected"
            library.rename(moved)
            library.symlink_to(moved, target_is_directory=True)
            with self.assertRaisesRegex(
                    POLICY.UntrustedHostInstallation, "symlinked path component"):
                self._validate_installation(entry)

    def test_installation_root_and_executable_path_failures_prevent_bootstrap(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-installation-") as temporary:
            root = pathlib.Path(temporary)
            entry = self._make_installation(root)
            with mock.patch.object(POLICY, "validate_executable",
                                   side_effect=POLICY.UntrustedExecutablePath(
                                       "bootstrap tool refused")) as validate_tool:
                with self.assertRaisesRegex(
                        POLICY.UntrustedExecutablePath, "bootstrap tool refused"):
                    self._validate_installation(entry)
            validate_tool.assert_called_once_with(POLICY.BOOTSTRAP_EXECUTABLES[0])

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)
            target = self._executable(root / "python3")
            alias = root / "python3-link"
            alias.symlink_to(target)
            message = self._validate(alias, uid_overrides={alias: 1000})
            self.assertIn("symlink is not root-owned", message)

    @staticmethod
    def _executable(path, mode=0o755):
        path.write_text("synthetic executable\n", encoding="utf-8")
        path.chmod(mode)
        return path

    @staticmethod
    def _directory(path, mode=0o755):
        path.mkdir()
        path.chmod(mode)
        return path

    def test_accepts_root_owned_0777_symlink_to_protected_executable(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)
            target_dir = root / "protected"
            self._directory(target_dir)
            target = self._executable(target_dir / "python3.14")
            alias = root / "python3"
            alias.symlink_to(target)

            self.assertEqual(os.lstat(alias).st_mode & 0o777, 0o777)
            self.assertIsNone(self._validate(alias))

    def test_rejects_symlink_with_unsafe_ownership(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)
            target = self._executable(root / "python3.14")
            alias = root / "python3"
            alias.symlink_to(target)

            message = self._validate(alias, uid_overrides={alias: 1000})
            self.assertIn("symlink is not root-owned", message)

    def test_rejects_target_under_writable_ancestry(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)
            writable = root / "writable"
            self._directory(writable)
            target = self._executable(writable / "python3.14")
            alias = root / "python3"
            alias.symlink_to(target)
            writable_mode = os.lstat(writable).st_mode | stat.S_IWGRP

            message = self._validate(alias, mode_overrides={writable: writable_mode})
            self.assertEqual(message, "executable path ancestor is not a protected directory")

    def test_rejects_unowned_intermediate_symlink_in_target_path(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)
            target_dir = root / "protected"
            self._directory(target_dir)
            self._executable(target_dir / "python3.14")
            intermediate = root / "target-dir"
            intermediate.symlink_to(target_dir, target_is_directory=True)
            alias = root / "python3"
            alias.symlink_to("target-dir/python3.14")

            message = self._validate(alias, uid_overrides={intermediate: 1000})
            self.assertIn("symlink is not root-owned", message)

    def test_rejects_writable_directory_reached_through_intermediate_symlink(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)
            writable = root / "writable-target"
            self._directory(writable)
            self._executable(writable / "python3.14")
            intermediate = root / "target-dir"
            intermediate.symlink_to(writable, target_is_directory=True)
            alias = root / "python3"
            alias.symlink_to("target-dir/python3.14")
            writable_mode = os.lstat(writable).st_mode | stat.S_IWOTH

            message = self._validate(alias, mode_overrides={writable: writable_mode})
            self.assertEqual(message, "executable path ancestor is not a protected directory")

    def test_rejects_unowned_non_executable_and_nonregular_final_targets(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="vm-bootstrap-") as temporary:
            root = pathlib.Path(temporary)

            unowned_target = self._executable(root / "unowned", mode=0o755)
            unowned_alias = root / "unowned-link"
            unowned_alias.symlink_to(unowned_target)
            message = self._validate(unowned_alias, uid_overrides={unowned_target: 1000})
            self.assertIn("not a protected root-owned regular file", message)

            non_executable = self._executable(root / "not-executable", mode=0o644)
            non_executable_alias = root / "non-executable-link"
            non_executable_alias.symlink_to(non_executable)
            message = self._validate(non_executable_alias)
            self.assertIn("not a protected root-owned regular file", message)

            directory = root / "directory-target"
            self._directory(directory)
            directory_alias = root / "directory-link"
            directory_alias.symlink_to(directory, target_is_directory=True)
            message = self._validate(directory_alias)
            self.assertIn("not a protected root-owned regular file", message)


if __name__ == "__main__":
    unittest.main()
