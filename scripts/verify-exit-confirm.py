#!/usr/bin/env python3
"""Live PTY verification for the Little Mester exit-confirmation plugin.

This launches a private OpenCode TUI (--standalone) with a temporary HOME and
only the plugin under test, then drives it through a pty. It checks the
behaviour that static tests cannot see:

  * Ctrl+D does not exit.
  * y/q type into the prompt while the confirmation dialog is closed.
  * Ctrl+C opens a visible "Close Little Mester?" dialog.
  * Esc, n and Ctrl+C cancel the dialog without exiting.
  * Y and Q confirm and exit.

Usage:
    python3 scripts/verify-exit-confirm.py [repo-root]

Requires: Python 3 and pexpect (installed in the lab venv). Exits non-zero on
any failed check. Requires exactly OpenCode v2.2.5. The script ignores inherited
OpenCode configuration, credentials, and session variables; it supplies a minimal
private server config and overrides the CLI plugin list/keybinds.
"""

import json
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import pexpect
except ImportError:  # pragma: no cover - environment guard
    sys.exit("pexpect is required: use /opt/venv/bin/python or `pip install pexpect`")

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
PLUGIN = os.path.join(ROOT, "agent", "opencode", "plugins", "little-mester-exit-confirm")

DIALOG_TEXT = "Close Little Mester?"
OPENCODE_BINARY = None
CONFIG_HELPER_PATH = os.path.join(ROOT, "lib", "vm", "opencode-cli-config.py")
CONFIG_SPEC = importlib.util.spec_from_file_location("opencode_cli_config", CONFIG_HELPER_PATH)
CONFIG_HELPER = importlib.util.module_from_spec(CONFIG_SPEC)
CONFIG_SPEC.loader.exec_module(CONFIG_HELPER)


class Driver:
    def __init__(self, home, native_cli_config=None):
        workspace = os.path.join(home, "workspace")
        server_config = os.path.join(home, "opencode.json")
        with open(server_config, "w", encoding="utf-8") as stream:
            json.dump({"$schema": "https://opencode.ai/config.json",
                       "autoupdate": False, "share": "disabled"}, stream)
        os.chmod(server_config, 0o600)
        config_dir = os.path.join(home, ".config", "opencode")
        os.makedirs(config_dir, mode=0o700, exist_ok=True)
        native_path = os.path.join(config_dir, "cli.json")
        with open(native_path, "w", encoding="utf-8") as stream:
            json.dump(native_cli_config or {}, stream)
        os.chmod(native_path, 0o600)
        cli_config = CONFIG_HELPER.build_cli_config(
            user_config=pathlib.Path(native_path))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        env.update(
            {
                "HOME": home,
                "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                "XDG_DATA_HOME": os.path.join(home, ".local/share"),
                "XDG_STATE_HOME": os.path.join(home, ".local/state"),
                "XDG_CACHE_HOME": os.path.join(home, ".cache"),
                "TERM": "xterm-256color",
                "COLORTERM": "truecolor",
                "OPENCODE_CONFIG": server_config,
                "OPENCODE_CLI_CONFIG_CONTENT": json.dumps(cli_config),
            }
        )
        self.child = pexpect.spawn(
            OPENCODE_BINARY,
            ["--standalone", workspace],
            cwd=workspace,
            env=env,
            encoding="utf-8",
            codec_errors="replace",
            dimensions=(40, 120),
            timeout=20,
        )
        self.log_path = os.path.join(home, "pty.log")
        self.log = open(self.log_path, "w", encoding="utf-8")  # noqa: SIM115
        self.buffer = ""
        self.wait(10)

    def wait(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            try:
                data = self.child.read_nonblocking(size=65536, timeout=0.2)
                if data:
                    self.buffer += data
                    self.log.write(data)
                    self.log.flush()
            except pexpect.TIMEOUT:
                pass
            except pexpect.EOF:
                break

    def send(self, text):
        self.child.send(text)
        self.wait(1.2)

    def ctrl(self, key):
        self.child.sendcontrol(key)
        self.wait(1.2)

    def alive(self):
        return self.child.isalive()

    def dialog_visible(self):
        return DIALOG_TEXT in self.buffer

    def close(self):
        if self.child.isalive():
            self.child.close(force=True)
        self.log.close()


def check(label, condition):
    print(("ok   " if condition else "FAIL ") + label)
    return bool(condition)


def main():
    global OPENCODE_BINARY
    OPENCODE_BINARY = shutil.which("opencode")
    if OPENCODE_BINARY is None:
        sys.exit("opencode v2.2.5 is required on PATH")
    try:
        version = subprocess.run([OPENCODE_BINARY, "--version"], check=False,
                                 capture_output=True, text=True, timeout=5,
                                 env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    except (OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"could not verify pinned OpenCode version: {error}")
    if version.returncode != 0 or version.stdout.strip() != "opencode v2.2.5":
        sys.exit("OpenCode v2.2.5 is required; refusing to test an unpinned binary")
    home = tempfile.mkdtemp(prefix="opencode-exit-confirm-")
    workspace = os.path.join(home, "workspace")
    os.mkdir(workspace, 0o700)
    driver = None
    failures = []
    try:
        driver = Driver(home)
        failures.append(not check("TUI started", driver.alive()))
        tracking_enabled = any(
            sequence in driver.buffer for sequence in
            ("\x1b[?1000h", "\x1b[?1002h", "\x1b[?1003h", "\x1b[?1006h"))
        failures.append(not check("default mouse setting keeps OpenCode mouse interactions enabled",
                                  tracking_enabled))

        driver.child.setwinsize(44, 132)
        driver.wait(0.3)
        failures.append(not check("PTY resize is applied", driver.alive()
                                  and driver.child.getwinsize() == (44, 132)))

        driver.ctrl("d")
        failures.append(not check("Ctrl+D does not exit", driver.alive()))

        driver.buffer = ""
        driver.send("yq")
        failures.append(not check("yq types with the dialog closed", driver.alive() and "yq" in driver.buffer))

        # CSI-u can carry Ctrl+Shift+C distinctly from Ctrl+C. This verifies
        # the plugin does not consume that modifier combination when delivered
        # distinctly; a host emulator may instead intercept it for copying.
        driver.buffer = ""
        driver.send("\x1b[99;6u")
        failures.append(not check("distinct Ctrl+Shift+C does not open exit dialog",
                                  driver.alive() and not driver.dialog_visible()))
        driver.send("\x1b[118;6u")
        failures.append(not check("distinct Ctrl+Shift+V does not open exit dialog",
                                  driver.alive() and not driver.dialog_visible()))

        driver.buffer = ""
        driver.ctrl("c")
        failures.append(not check("Ctrl+C opens the confirmation dialog", driver.alive() and driver.dialog_visible()))

        driver.send("\x1b")
        failures.append(not check("Esc cancels without exiting", driver.alive()))

        driver.buffer = ""
        driver.ctrl("c")
        failures.append(not check("Ctrl+C reopens after cancel", driver.alive() and driver.dialog_visible()))
        driver.send("n")
        failures.append(not check("n cancels without exiting", driver.alive()))

        driver.buffer = ""
        driver.ctrl("c")
        driver.ctrl("c")
        failures.append(not check("Ctrl+C cancels without exiting", driver.alive()))

        driver.buffer = ""
        driver.ctrl("c")
        driver.send("Y")
        time.sleep(1.5)
        failures.append(not check("Y confirms and exits", not driver.alive()))
        driver.close()

        driver = Driver(home, {"mouse": True})
        tracking_enabled = any(
            sequence in driver.buffer for sequence in
            ("\x1b[?1000h", "\x1b[?1002h", "\x1b[?1003h", "\x1b[?1006h"))
        failures.append(not check("explicit native mouse setting preserves OpenCode capture",
                                  tracking_enabled))
        driver.close()

        driver = Driver(home, {"mouse": False})
        tracking_enabled = any(
            sequence in driver.buffer for sequence in
            ("\x1b[?1000h", "\x1b[?1002h", "\x1b[?1003h", "\x1b[?1006h"))
        failures.append(not check("explicit native mouse false releases capture",
                                  not tracking_enabled))
        driver.close()

        driver = Driver(home)
        driver.ctrl("c")
        driver.send("Q")
        time.sleep(1.5)
        failures.append(not check("Q confirms and exits", not driver.alive()))

        driver = Driver(home)
        driver.buffer = ""
        driver.ctrl("z")
        driver.send("zprobe")
        failures.append(not check("Ctrl+Z leaves TUI responsive", driver.alive() and "zprobe" in driver.buffer))
    finally:
        if driver:
            driver.close()
        if any(failures):
            print(f"\nPTY log kept at: {driver.log_path if driver else home}")
        else:
            shutil.rmtree(home, ignore_errors=True)

    failed = sum(failures)
    if failed:
        print(f"\n{failed} check(s) failed")
        return 1
    print("\nAll live exit-confirmation checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
