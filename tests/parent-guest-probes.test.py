#!/usr/bin/env python3
"""Behavioral tests for protected persistent-parent guest diagnostics."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import os
import pathlib
import sqlite3
import subprocess
import tempfile
import unittest
from io import BytesIO
from unittest import mock
from urllib.parse import urlsplit


ROOT = pathlib.Path(__file__).resolve().parent.parent
HELPER_PATH = ROOT / "lib/vm/parent-guest-probes.py"
SPEC = importlib.util.spec_from_file_location("parent_guest_probes", HELPER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("persistent-parent guest probe helper is unavailable")
PROBES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBES)


class ParentGuestProbeTests(unittest.TestCase):
    def test_guest_inventory_includes_runtime_policy_logo_and_managed_package_layout(self):
        inspected = []

        def missing(path):
            inspected.append(path)
            raise FileNotFoundError(path)

        with mock.patch.object(PROBES.os, "lstat", side_effect=missing):
            PROBES.inspect_guest()
        required = {
            "/usr/local/libexec/opencode-version.py",
            "/usr/local/libexec/lm-opencode-cli-config.py",
            "/etc/opencode/plugins/little-mester-logo/package.json",
            "/etc/opencode/plugins/little-mester-logo/tui.tsx",
            "/usr/local/lib/node_modules/@opencode/cli/bin/opencode.exe",
            "/usr/local/lib/node_modules/@opencode/cli-linux-x64/bin/opencode",
            "/usr/local/lib/node_modules/@opencode/cli-linux-x64-baseline/bin/opencode",
        }
        self.assertTrue(required.issubset(set(inspected)))

    def test_model_probe_reports_presence_without_echoing_model_identifier(self):
        result = subprocess.CompletedProcess(
            ["opencode"], 0, b"openai/gpt-test\nopenai/other\n", b"")
        with mock.patch.object(PROBES.subprocess, "run", return_value=result) as run:
            report = PROBES.models_probe("openai/gpt-test", workspace=pathlib.Path("/workspace"))

        self.assertEqual(report["status"], "OK")
        self.assertTrue(report["model_list_command_succeeded"])
        self.assertTrue(report["selected_openai_model_listed"])
        self.assertTrue(report["empty_user_data_before_probe"])
        self.assertNotIn("openai/gpt-test", json.dumps(report))
        self.assertEqual(run.call_args.args[0], [
            "/usr/local/bin/opencode", "models", "--standalone"])
        self.assertEqual(run.call_args.kwargs["cwd"], pathlib.Path("/workspace"))

    def test_auth_probe_reads_only_the_active_openai_credential_presence(self):
        with tempfile.TemporaryDirectory(prefix="parent-auth-probe-") as temporary:
            database = pathlib.Path(temporary) / "opencode.db"
            connection = sqlite3.connect(database)
            connection.execute("CREATE TABLE credential(integration_id TEXT, active INTEGER)")
            connection.executemany("INSERT INTO credential VALUES (?,?)", (
                ("openai", 1), ("openai", 0), ("other", 1)))
            connection.commit()
            connection.close()
            database.chmod(0o600)
            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                self.assertEqual(PROBES.auth_check(database=database),
                                 {"openai_credential_present": True})
            database.chmod(0o644)
            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                with self.assertRaises(SystemExit) as error:
                    PROBES.auth_check(database=database)
            self.assertEqual(error.exception.code, 44)

    def test_network_probe_distinguishes_expected_proxy_blocking_from_failure(self):
        class Connection:
            def __init__(self, response):
                self.response = response
                self.request = None

            def settimeout(self, _timeout):
                pass

            def sendall(self, request):
                self.request = request

            def makefile(self, _mode):
                return BytesIO(self.response)

            def close(self):
                pass

        public = Connection(b"HTTP/1.1 200 Connection established\r\n")
        private = Connection(b"HTTP/1.1 403 Forbidden\r\n")
        with mock.patch.object(PROBES.socket, "create_connection",
                               side_effect=(public, private, OSError("blocked"))):
            result = PROBES.network_check()
        self.assertEqual(result, {
            "public_proxy": "PASS", "private_proxy": "BLOCKED", "direct_public": "BLOCKED"})
        self.assertIn(b"CONNECT example.com:443", public.request)
        self.assertIn(b"CONNECT 127.0.0.1:80", private.request)

    def test_terminal_probe_uses_fixed_argv_and_bounded_outputs(self):
        terminfo = subprocess.CompletedProcess([], 0, b"clear=\\E[H\\E[2J,\n", b"")
        clear = subprocess.CompletedProcess([], 0, b"\x1b[H\x1b[2J", b"")
        with mock.patch.object(PROBES.subprocess, "run", side_effect=(terminfo, clear)) as run:
            report = PROBES.term_probe("xterm-256color")
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(run.call_args_list[0].args[0],
                         ["/usr/bin/infocmp", "-1", "xterm-256color"])
        self.assertEqual(run.call_args_list[1].args[0], ["/usr/bin/clear"])


    def test_tui_state_reports_only_loopback_service_and_session_count(self):
        with tempfile.TemporaryDirectory(prefix="parent-service-state-") as temporary:
            database = pathlib.Path(temporary) / "opencode.db"
            connection = sqlite3.connect(database)
            connection.execute("create table session_message(session_id text, type text)")
            connection.execute("insert into session_message values (?, ?)", ("fixture-session", "user"))
            connection.commit()
            connection.close()
            response = subprocess.CompletedProcess(
                [], 0, b"OpenCode service running at http://127.0.0.1:49374\n", b"")
            with (mock.patch.object(PROBES, "OPENCODE_DB", database),
                  mock.patch.object(PROBES.subprocess, "run", return_value=response) as run):
                state = PROBES.tui_state()
            self.assertEqual(state, {"status": "OK", "service_loopback": True,
                                     "session_count": 1, "target_count": 1})
            self.assertEqual(run.call_args.args[0],
                             ["/usr/local/bin/opencode", "service", "status"])
            self.assertEqual(run.call_args.kwargs["timeout"], 5)

    def test_tui_state_rejects_extra_or_malformed_service_endpoints(self):
        bad_statuses = (
            b"OpenCode service running at http://127.0.0.1:49374 "
            b"http://10.0.2.2:49374\n",
            b"OpenCode service running at http://127.0.0.1:49374 unexpected\n",
            b"OpenCode service running at http://127.0.0.1:65536\n",
            b"OpenCode service running at http://127.0.0.1:0\n",
        )
        for status_output in bad_statuses:
            with self.subTest(status_output=status_output):
                response = subprocess.CompletedProcess([], 0, status_output, b"")
                with (mock.patch.object(PROBES, "OPENCODE_DB", pathlib.Path("/missing/db")),
                      mock.patch.object(PROBES.subprocess, "run", return_value=response)):
                    state = PROBES.tui_state()
                self.assertEqual(state["status"], "UNAVAILABLE")
                self.assertIs(state["service_loopback"], False)

    def test_tui_state_accepts_bare_loopback_url_from_service_status(self):
        response = subprocess.CompletedProcess([], 0, b"http://127.0.0.1:49374\n", b"")
        with (mock.patch.object(PROBES, "OPENCODE_DB", pathlib.Path("/missing/db")),
              mock.patch.object(PROBES.subprocess, "run", return_value=response)):
            state = PROBES.tui_state()
        self.assertEqual(state["status"], "OK")
        self.assertIs(state["service_loopback"], True)

    def test_protection_prepare_creates_only_fixed_owned_negative_control(self):
        with tempfile.TemporaryDirectory(prefix="parent-protection-prepare-") as temporary:
            workspace = pathlib.Path(temporary) / "workspace"
            workspace.mkdir(mode=0o750)
            workspace.chmod(0o750)
            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                result = PROBES.protection_prepare(workspace=workspace)
                self.assertEqual(result["status"], "PREPARED")
                self.assertEqual((workspace / "opencode.json").read_bytes(),
                                 PROBES.HOSTILE_CONFIG_BYTES)
                plugin = workspace / ".opencode/plugins" / PROBES.HOSTILE_PLUGIN_NAME / "index.ts"
                self.assertEqual(plugin.read_bytes(), PROBES.HOSTILE_PLUGIN_BYTES)
                (workspace / "unrelated").write_text("preserve", encoding="ascii")
                self.assertEqual(PROBES.protection_prepare(workspace=workspace)["status"],
                                 "PREPARED")
                self.assertEqual((workspace / "unrelated").read_text(encoding="ascii"), "preserve")
                PROBES.protection_cleanup(workspace=workspace)
                self.assertEqual((workspace / "unrelated").read_text(encoding="ascii"), "preserve")

    def test_telemetry_probe_requires_positive_control_and_disabled_control(self):
        calls = []

        def fake_run(argv, *, env, **_kwargs):
            calls.append(argv)
            if env.get("OTEL_SDK_DISABLED") == "false":
                endpoint = urlsplit(env["OTEL_EXPORTER_OTLP_ENDPOINT"])
                connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=2)
                try:
                    for path in ("/v1/traces", "/v1/logs"):
                        connection.request("POST", path, body=b"{}")
                        response = connection.getresponse()
                        response.read()
                        if response.status != 200:
                            return subprocess.CompletedProcess(argv, 1, b"", b"")
                finally:
                    connection.close()
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with mock.patch.object(PROBES.subprocess, "run", side_effect=fake_run):
            result = PROBES.telemetry_probe()
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["positive_control_exported_to_loopback"])
        self.assertTrue(result["no_exporter_configured_control_exported_nothing"])
        self.assertEqual(len(calls), 2)

    def test_protection_check_observes_protected_config_runtime_and_positive_control(self):
        with tempfile.TemporaryDirectory(prefix="parent-protection-check-") as temporary:
            workspace = pathlib.Path(temporary) / "workspace"
            workspace.mkdir(mode=0o750)
            (workspace / "opencode.json").write_bytes(PROBES.HOSTILE_CONFIG_BYTES)
            (workspace / "opencode.json").chmod(0o600)
            docs = [{"type": "document", "path": "/etc/opencode/opencode.json",
                     "info": {"update": "disable", "share": "disabled"}}]

            def fake_run(argv, **kwargs):
                if argv[1:3] == ["debug", "config"]:
                    configured = kwargs["env"]["OPENCODE_CONFIG"]
                    if configured != "/etc/opencode/opencode.json":
                        document = [{"type": "document", "path": configured,
                                     "info": {"update": "auto", "share": "auto"}}]
                    else:
                        document = docs
                    return subprocess.CompletedProcess(argv, 0, json.dumps(document).encode(), b"")
                if argv[1:3] == ["list-panes", "-t"]:
                    return subprocess.CompletedProcess(argv, 0, b"4242\n", b"")
                if argv[1:3] == ["share", "--help"]:
                    return subprocess.CompletedProcess(
                        argv, 0, b"SUBCOMMANDS\n  auth      Authentication\n  session   Session\n", b"")
                if argv[1:] == ["--version"]:
                    return subprocess.CompletedProcess(
                        argv, 0,
                        f"{PROBES.OPENCODE_VERSION_POLICY.EXPECTED_EXECUTABLE_OUTPUT}\n".encode(),
                        b"")
                self.fail(f"unexpected protected configuration probe: {argv}")

            process_environment = (
                "OPENCODE_DISABLE_PROJECT_CONFIG=1\0OPENCODE_CONFIG=/etc/opencode/opencode.json\0"
                "OPENCODE_CLI_CONFIG_CONTENT=" + json.dumps({
                    "plugins": ["/etc/opencode/plugins/little-mester-exit-confirm",
                                "/etc/opencode/plugins/little-mester-logo"],
                    "keybinds": {"app.exit": "none", "prompt.clear": "none",
                                 "terminal.suspend": "none"},
                }, separators=(",", ":")) + "\0"
                "OPENCODE_DISABLE_AUTOUPDATE=1\0OPENCODE_DISABLE_SHARE=1\0"
                "DO_NOT_TRACK=1\0OPENCODE_DISABLE_TELEMETRY=1\0"
                "DISABLE_ERROR_REPORTING=1\0OTEL_SDK_DISABLED=true\0"
                "OTEL_TRACES_EXPORTER=none\0OTEL_LOGS_EXPORTER=none\0"
                "OTEL_METRICS_EXPORTER=none\0SENTRY_DSN=\0")
            real_read_bytes = pathlib.Path.read_bytes
            real_read_text = pathlib.Path.read_text

            def read_text(path, *args, **kwargs):
                if str(path) == "/proc/4242/comm":
                    return "opencode\n"
                if str(path) == "/proc/4242/status":
                    return f"Name:\topencode\nUid:\t{PROBES.GUEST_UID}\t{PROBES.GUEST_UID}\t{PROBES.GUEST_UID}\t{PROBES.GUEST_UID}\n"
                return real_read_text(path, *args, **kwargs)

            def read_bytes(path):
                if str(path) == "/proc/4242/environ":
                    return process_environment.encode()
                if str(path) == "/proc/4242/cmdline":
                    return b"/usr/local/bin/opencode\0serve\0--service\0"
                return real_read_bytes(path)

            realpath = os.path.realpath

            def fake_realpath(path):
                if str(path) == "/proc/4242/cwd":
                    return str(workspace)
                return realpath(path)

            real_iterdir = pathlib.Path.iterdir

            def iterdir(path):
                if str(path) == "/proc":
                    return iter((pathlib.Path("/proc/4242"),))
                return real_iterdir(path)

            with (mock.patch.object(PROBES.subprocess, "run", side_effect=fake_run),
                  mock.patch.object(pathlib.Path, "read_bytes", autospec=True,
                                    side_effect=read_bytes),
                  mock.patch.object(pathlib.Path, "read_text", autospec=True,
                                    side_effect=read_text),
                  mock.patch.object(pathlib.Path, "iterdir", autospec=True,
                                    side_effect=iterdir)):
                result = PROBES.protection_check(workspace=workspace)

            for key in (
                "project_config_ignored", "protected_update_disabled", "protected_share_disabled",
                "update_share_positive_control_accepted", "hostile_fixture_is_expected_negative_control",
                "share_command_absent_from_pinned_runtime", "hostile_plugin_not_executed",
                "runtime_project_config_disabled", "managed_service_process_unique",
                "runtime_config_path_protected", "runtime_plugin_config_protected",
                "runtime_autoupdate_disabled", "runtime_sharing_disabled", "runtime_telemetry_optout",
                "runtime_error_reporting_off", "runtime_otel_sdk_disabled",
                "runtime_otel_exporters_disabled", "runtime_otlp_exporter_absent",
                "runtime_opencode_version_supported",
            ):
                self.assertTrue(result[key], key)
            self.assertFalse(result["hostile_fixture_cleaned_after_probe"])

    def test_history_probe_checks_exact_prompt_model_and_conversation_order(self):
        with tempfile.TemporaryDirectory(prefix="parent-history-probe-") as temporary:
            database = pathlib.Path(temporary) / "opencode.db"
            connection = sqlite3.connect(database)
            connection.execute(
                "CREATE TABLE session_message(session_id TEXT, type TEXT, seq INTEGER, data TEXT)")
            session_id = "ses-private-history-fixture"
            first, second = "AB12CD34EF56", "9876ZYXWVU12"
            rows = (
                (session_id, "user", 1, json.dumps({
                    "text": f"Reverse this string and return only the result: {first}"})),
                (session_id, "assistant", 2, json.dumps({
                    "content": [{"type": "text", "text": first[::-1]}],
                    "model": {"providerID": "openai", "id": "gpt-test"}})),
                (session_id, "user", 3, json.dumps({
                    "text": f"Reverse this string and return only the result: {second}"})),
                (session_id, "assistant", 4, json.dumps({
                    "content": [{"type": "text", "text": second[::-1]}],
                    "model": {"providerID": "openai", "id": "gpt-test"}})),
            )
            connection.executemany("INSERT INTO session_message VALUES (?,?,?,?)", rows)
            connection.commit()
            connection.close()
            database.chmod(0o600)

            with mock.patch.object(PROBES, "GUEST_UID", os.getuid() + 1):
                with self.assertRaises(SystemExit) as error:
                    PROBES.history_probe(second, second[::-1], "openai/gpt-test", first,
                                         database=database)
            self.assertEqual(error.exception.code, 44)

            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                report = PROBES.history_probe(
                    second, second[::-1], "openai/gpt-test", first, database=database)
            self.assertTrue(report["first_response_persisted"])
            self.assertTrue(report["second_response_persisted"])
            self.assertTrue(report["same_session"])
            self.assertTrue(report["conversation_ordered"])
            self.assertEqual(report["session_id_sha256"], hashlib.sha256(
                session_id.encode()).hexdigest())
            self.assertNotIn(first, json.dumps(report))
            self.assertNotIn(second, json.dumps(report))
            self.assertNotIn(session_id, json.dumps(report))

            connection = sqlite3.connect(database)
            connection.execute("UPDATE session_message SET data=? WHERE seq=2", (json.dumps({
                "content": [{"type": "text", "text": "The answer is " + first[::-1]}],
                "snapshot": {"start": first[::-1]},
                "model": {"providerID": "openai", "id": "gpt-test"},
            }),))
            connection.commit()
            connection.close()
            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                self.assertFalse(PROBES.history_probe(
                    first, first[::-1], "openai/gpt-test", "-", database=database
                )["first_response_persisted"])

            connection = sqlite3.connect(database)
            connection.execute("UPDATE session_message SET data=? WHERE seq=2", (json.dumps({
                "content": [{"type": "text", "text": first[::-1]}],
                "model": {"providerID": "openai", "id": "gpt-test"},
            }),))
            connection.execute("UPDATE session_message SET seq=seq+10 WHERE seq IN (1, 2)")
            connection.commit()
            connection.close()
            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                report = PROBES.history_probe(
                    second, second[::-1], "openai/gpt-test", first, database=database)
            self.assertFalse(report["conversation_ordered"])

    def test_workspace_canary_requires_exact_owner_mode_and_payload(self):
        with tempfile.TemporaryDirectory(prefix="parent-canary-") as temporary:
            workspace = pathlib.Path(temporary) / "workspace"
            workspace.mkdir(mode=0o750)
            workspace.chmod(0o750)
            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                created = PROBES.canary_create(workspace=workspace)
                self.assertEqual(created["status"], "CREATED")
                self.assertEqual(PROBES.canary_check(workspace=workspace)["status"], "PRESENT")
                marker = workspace / PROBES.CANARY_NAME
                marker.write_bytes(b"different contents")
                marker.chmod(0o600)
                with self.assertRaises(SystemExit) as error:
                    PROBES.canary_check(workspace=workspace)
                self.assertEqual(error.exception.code, 45)
                marker.write_bytes(PROBES.CANARY)
                marker.chmod(0o600)
                with mock.patch.object(PROBES, "GUEST_UID", os.getuid() + 1):
                    with self.assertRaises(SystemExit) as error:
                        PROBES.canary_remove(workspace=workspace)
                self.assertEqual(error.exception.code, 44)
                self.assertEqual(PROBES.canary_remove(workspace=workspace)["status"], "REMOVED")
                self.assertFalse(marker.exists())

    def test_protection_cleanup_removes_only_exact_fixtures(self):
        with tempfile.TemporaryDirectory(prefix="parent-protection-") as temporary:
            workspace = pathlib.Path(temporary) / "workspace"
            workspace.mkdir(mode=0o750)
            workspace.chmod(0o750)
            plugin_dir = workspace / ".opencode/plugins" / PROBES.HOSTILE_PLUGIN_NAME
            plugin_dir.mkdir(parents=True, mode=0o700)
            for path in (workspace / ".opencode", workspace / ".opencode/plugins", plugin_dir):
                path.chmod(0o700)
            config = workspace / "opencode.json"
            config.write_bytes(PROBES.HOSTILE_CONFIG_BYTES)
            config.chmod(0o600)
            plugin = plugin_dir / "index.ts"
            plugin.write_bytes(PROBES.HOSTILE_PLUGIN_BYTES)
            plugin.chmod(0o600)

            with mock.patch.object(PROBES, "GUEST_UID", os.getuid() + 1):
                with self.assertRaises(SystemExit) as error:
                    PROBES.protection_cleanup(workspace=workspace)
            self.assertEqual(error.exception.code, 44)
            self.assertTrue(config.exists())
            self.assertTrue(plugin.exists())

            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                self.assertEqual(PROBES.protection_cleanup(workspace=workspace),
                                 {"status": "REMOVED"})
            self.assertFalse(config.exists())
            self.assertFalse((workspace / ".opencode").exists())

    def test_protection_cleanup_refuses_symlinked_parent_without_deleting(self):
        with tempfile.TemporaryDirectory(prefix="parent-protection-symlink-") as temporary:
            workspace = pathlib.Path(temporary) / "workspace"
            outside = pathlib.Path(temporary) / "outside"
            workspace.mkdir(mode=0o750)
            outside.mkdir(mode=0o700)
            config = workspace / "opencode.json"
            config.write_bytes(PROBES.HOSTILE_CONFIG_BYTES)
            config.chmod(0o600)
            marker = outside / "index.ts"
            marker.write_bytes(PROBES.HOSTILE_PLUGIN_BYTES)
            marker.chmod(0o600)
            (workspace / ".opencode").symlink_to(outside, target_is_directory=True)

            with mock.patch.object(PROBES, "GUEST_UID", os.getuid()):
                with self.assertRaises(OSError):
                    PROBES.protection_cleanup(workspace=workspace)
            self.assertTrue(config.exists())
            self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
