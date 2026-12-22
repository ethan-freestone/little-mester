#!/usr/bin/env python3
"""Run production profile-account commands against disposable shadow databases."""

from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parent.parent
REAL_RUN = subprocess.run
ACCOUNT_COMMANDS = {
    "/usr/sbin/groupadd", "/usr/sbin/useradd", "/usr/sbin/usermod",
    "/usr/sbin/userdel", "/usr/sbin/groupdel",
}


def load_control():
    path = ROOT / "lib/vm/profile-control.py"
    spec = importlib.util.spec_from_file_location(
        "test_profile_account_commands_control", path,
        loader=importlib.machinery.SourceFileLoader(
            "test_profile_account_commands_control", str(path)))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CONTROL = load_control()


class DisposableAccountDatabase:
    def __init__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lm-profile-account-db-")
        self.root = pathlib.Path(self.temporary.name)
        etc = self.root / "etc"
        (etc / "default").mkdir(parents=True)
        (etc / "passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\n", encoding="ascii")
        (etc / "group").write_text("root:x:0:\n", encoding="ascii")
        (etc / "shadow").write_text(
            "root:*:19000:0:99999:7:::\n", encoding="ascii")
        (etc / "gshadow").write_text("root:*::\n", encoding="ascii")
        (etc / "login.defs").write_text(
            "UID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\nGID_MAX 60000\n"
            "USERGROUPS_ENAB no\n", encoding="ascii")
        (etc / "default/useradd").write_text(
            "GROUP=0\nHOME=/nonexistent\nSHELL=/usr/sbin/nologin\n",
            encoding="ascii")
        self.commands: list[list[str]] = []
        self.host_passwd = pathlib.Path("/etc/passwd").read_bytes()
        self.host_group = pathlib.Path("/etc/group").read_bytes()
        host_db_paths = (
            "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
            "/etc/passwd-", "/etc/group-", "/etc/shadow-", "/etc/gshadow-",
            "/etc/subuid", "/etc/subgid",
        )
        self.host_db_stats = {}
        for name in host_db_paths:
            path = pathlib.Path(name)
            try:
                info = path.lstat()
            except FileNotFoundError:
                self.host_db_stats[name] = None
            else:
                self.host_db_stats[name] = (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    stat.S_IMODE(info.st_mode))

    def close(self):
        self.assert_host_accounts_unchanged()
        self.temporary.cleanup()

    def assert_host_accounts_unchanged(self):
        if pathlib.Path("/etc/passwd").read_bytes() != self.host_passwd:
            raise AssertionError("isolated account test modified host /etc/passwd")
        if pathlib.Path("/etc/group").read_bytes() != self.host_group:
            raise AssertionError("isolated account test modified host /etc/group")
        for name, before in self.host_db_stats.items():
            path = pathlib.Path(name)
            try:
                info = path.lstat()
            except FileNotFoundError:
                after = None
            else:
                after = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                         stat.S_IMODE(info.st_mode))
            if after != before:
                raise AssertionError(f"isolated account test modified host {name}")

    def invoke(self, argv: list[str], **kwargs):
        if not argv or argv[0] not in ACCOUNT_COMMANDS:
            raise AssertionError(f"unexpected command outside the account fixture: {argv!r}")
        command = [argv[0], "-P", str(self.root), *argv[1:]]
        self.commands.append(list(argv))
        return REAL_RUN(command, **kwargs)

    def _passwd_rows(self):
        rows = []
        for line in (self.root / "etc/passwd").read_text(encoding="ascii").splitlines():
            name, password, uid, gid, gecos, home, shell = line.split(":", 6)
            rows.append(SimpleNamespace(
                pw_name=name, pw_passwd=password, pw_uid=int(uid), pw_gid=int(gid),
                pw_gecos=gecos, pw_dir=home, pw_shell=shell))
        return rows

    def _group_rows(self):
        rows = []
        for line in (self.root / "etc/group").read_text(encoding="ascii").splitlines():
            name, password, gid, members = line.split(":", 3)
            rows.append(SimpleNamespace(
                gr_name=name, gr_passwd=password, gr_gid=int(gid),
                gr_mem=members.split(",") if members else []))
        return rows

    def getpwnam(self, name: str):
        for row in self._passwd_rows():
            if row.pw_name == name:
                return row
        raise KeyError(name)

    def getpwuid(self, uid: int):
        for row in self._passwd_rows():
            if row.pw_uid == uid:
                return row
        raise KeyError(uid)

    def getpwall(self):
        return self._passwd_rows()

    def getgrnam(self, name: str):
        for row in self._group_rows():
            if row.gr_name == name:
                return row
        raise KeyError(name)

    def getgrgid(self, gid: int):
        for row in self._group_rows():
            if row.gr_gid == gid:
                return row
        raise KeyError(gid)

    def getgrall(self):
        return self._group_rows()

    def getgrouplist(self, name: str, primary_gid: int):
        return sorted({primary_gid, *(group.gr_gid for group in self._group_rows()
                                      if name in group.gr_mem)})

    @contextlib.contextmanager
    def patch_control(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(CONTROL.subprocess, "run",
                                                  side_effect=self.invoke))
            for name in ("getpwnam", "getpwuid", "getpwall"):
                stack.enter_context(mock.patch.object(
                    CONTROL.pwd, name, side_effect=getattr(self, name)))
            for name in ("getgrnam", "getgrgid", "getgrall"):
                stack.enter_context(mock.patch.object(
                    CONTROL.grp, name, side_effect=getattr(self, name)))
            stack.enter_context(mock.patch.object(
                CONTROL.os, "getgrouplist", side_effect=self.getgrouplist))
            yield

    def create_blank_account(self, name: str, home: str):
        group = self.invoke(["/usr/sbin/groupadd", "--system", name],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False)
        if group.returncode:
            raise AssertionError(group.stderr.decode("utf-8", "replace"))
        user = self.invoke([
            "/usr/sbin/useradd", "--system", "--no-create-home", "--no-log-init",
            "--home-dir", home, "--shell", "/usr/sbin/nologin", "--gid", name, name,
        ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False)
        if user.returncode:
            raise AssertionError(user.stderr.decode("utf-8", "replace"))
        return self.getpwnam(name), self.getgrnam(name)


@unittest.skipUnless(all(pathlib.Path(path).is_file() for path in ACCOUNT_COMMANDS),
                     "shadow account-management commands are unavailable")
class ProfileAccountCommandTests(unittest.TestCase):
    def setUp(self):
        self.database = DisposableAccountDatabase()

    def tearDown(self):
        self.database.close()

    def test_production_creation_uses_exact_owner_bound_markers_and_real_commands(self):
        db = self.database
        owner_uid = 205
        vm_marker = CONTROL._profile_account_marker(owner_uid, "dev", "vm")
        proxy_marker = CONTROL._profile_account_marker(owner_uid, "dev", "proxy")
        self.assertEqual(vm_marker, "little-mester-vm-profile-v1/205/dev/vm")
        self.assertEqual(proxy_marker, "little-mester-vm-profile-v1/205/dev/proxy")
        self.assertNotIn(":", vm_marker)
        self.assertNotIn(":", proxy_marker)

        with db.patch_control():
            vm_uid, vm_gid = CONTROL._create_account(
                "lmv-dev", CONTROL.STATE_ROOT / "dev" / "vm", marker=vm_marker)
            proxy_uid, proxy_gid = CONTROL._create_account(
                "lmp-dev", pathlib.Path("/var/empty"), marker=proxy_marker)
            mapping = {
                "name": "dev", "owner_uid": owner_uid,
                "accounts": {
                    "vm": {"name": "lmv-dev", "uid": vm_uid, "gid": vm_gid},
                    "proxy": {"name": "lmp-dev", "uid": proxy_uid, "gid": proxy_gid},
                },
            }
            CONTROL._verify_profile_accounts(mapping)

        vm_record = db.getpwnam("lmv-dev")
        proxy_record = db.getpwnam("lmp-dev")
        self.assertEqual(vm_record.pw_gecos, vm_marker)
        self.assertEqual(proxy_record.pw_gecos, proxy_marker)
        self.assertEqual((vm_record.pw_dir, vm_record.pw_shell),
                         (str(CONTROL.STATE_ROOT / "dev" / "vm"), "/usr/sbin/nologin"))
        self.assertEqual((proxy_record.pw_dir, proxy_record.pw_shell),
                         ("/var/empty", "/usr/sbin/nologin"))
        useradds = [command for command in db.commands if command[0] == "/usr/sbin/useradd"]
        self.assertEqual(len(useradds), 2)
        for command, expected_marker in zip(useradds, (vm_marker, proxy_marker), strict=True):
            self.assertEqual(command[command.index("--comment") + 1], expected_marker)
            self.assertIn("--no-log-init", command)
            self.assertNotIn("--create-home", command)
        self.assertEqual(len([command for command in db.commands
                              if command[0] == "/usr/sbin/groupadd"]), 2)

    def test_real_useradd_reproduces_colon_exit_three_without_creating_a_user(self):
        db = self.database
        with db.patch_control():
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                CONTROL._create_account(
                    "lmv-colon", CONTROL.STATE_ROOT / "colon" / "vm",
                    marker="little-mester-profile:colon:vm")
            with self.assertRaisesRegex(CONTROL.Refused, "preserving pre-existing profile group"):
                CONTROL._system_account_absent("lmv-colon")
        self.assertEqual(failure.exception.returncode, 3)
        self.assertEqual([row.pw_name for row in db.getpwall()], ["root"])
        self.assertEqual(db.getgrnam("lmv-colon").gr_name, "lmv-colon")
        self.assertEqual([command[0] for command in db.commands], [
            "/usr/sbin/groupadd", "/usr/sbin/useradd"])

    def test_blank_comment_migration_and_removal_use_real_shadow_commands(self):
        db = self.database
        home = str(CONTROL.STATE_ROOT / "migrated" / "vm")
        user, group = db.create_blank_account("lmv-migrated", home)
        marker = CONTROL._profile_account_marker(205, "migrated", "vm")
        mapping = {
            "name": "migrated", "owner_uid": 205,
            "accounts": {"vm": {"name": user.pw_name,
                                 "uid": user.pw_uid, "gid": group.gr_gid}},
        }
        instance = SimpleNamespace(vm_state=pathlib.Path(home))

        with db.patch_control():
            CONTROL._mark_removal_account(mapping, instance, "vm")
            self.assertEqual(db.getpwnam("lmv-migrated").pw_gecos, marker)
            CONTROL._remove_service_user(mapping, instance, "vm")
            CONTROL._remove_service_group(mapping, "vm")

        self.assertEqual(db.getpwall(), [db.getpwnam("root")])
        with self.assertRaises(KeyError):
            db.getgrnam("lmv-migrated")
        self.assertEqual([command[0] for command in db.commands], [
            "/usr/sbin/groupadd", "/usr/sbin/useradd", "/usr/sbin/usermod",
            "/usr/sbin/userdel", "/usr/sbin/groupdel"])
        userdel = next(command for command in db.commands if command[0] == "/usr/sbin/userdel")
        self.assertNotIn("-r", userdel)

    def test_blank_marker_is_allowed_only_for_safe_stop_or_removal_verification(self):
        db = self.database
        owner_uid = 205
        vm_marker = CONTROL._profile_account_marker(owner_uid, "dev", "vm")
        proxy_marker = CONTROL._profile_account_marker(owner_uid, "dev", "proxy")
        with db.patch_control():
            vm_uid, vm_gid = CONTROL._create_account(
                "lmv-dev", CONTROL.STATE_ROOT / "dev" / "vm", marker=vm_marker)
            proxy_uid, proxy_gid = CONTROL._create_account(
                "lmp-dev", pathlib.Path("/var/empty"), marker=proxy_marker)
            for name in ("lmv-dev", "lmp-dev"):
                result = db.invoke(
                    ["/usr/sbin/usermod", "--comment", "", name],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, check=False)
                self.assertEqual(result.returncode, 0,
                                 result.stderr.decode("utf-8", "replace"))
            mapping = {
                "name": "dev", "owner_uid": owner_uid,
                "accounts": {
                    "vm": {"name": "lmv-dev", "uid": vm_uid, "gid": vm_gid},
                    "proxy": {"name": "lmp-dev", "uid": proxy_uid, "gid": proxy_gid},
                },
            }
            CONTROL._verify_profile_accounts(mapping, allow_blank_marker=True)
            with self.assertRaisesRegex(CONTROL.Refused, "marker is foreign"):
                CONTROL._verify_profile_accounts(mapping)

    def test_existing_identity_verification_rejects_foreign_supplementary_membership(self):
        db = self.database
        marker = CONTROL._profile_account_marker(205, "dev", "vm")
        with db.patch_control():
            uid, gid = CONTROL._create_account(
                "lmv-dev", CONTROL.STATE_ROOT / "dev" / "vm", marker=marker)
            proxy_uid, proxy_gid = CONTROL._create_account(
                "lmp-dev", pathlib.Path("/var/empty"),
                marker=CONTROL._profile_account_marker(205, "dev", "proxy"))
            (db.root / "etc/group").write_text(
                (db.root / "etc/group").read_text(encoding="ascii")
                + f"foreign:x:700:lmv-dev\n", encoding="ascii")
            mapping = {"name": "dev", "owner_uid": 205,
                       "accounts": {
                           "vm": {"name": "lmv-dev", "uid": uid, "gid": gid},
                           "proxy": {"name": "lmp-dev", "uid": proxy_uid, "gid": proxy_gid},
                       }}
            with self.assertRaisesRegex(CONTROL.Refused, "supplementary group"):
                CONTROL._verify_profile_accounts(mapping)


if __name__ == "__main__":
    unittest.main()
