#!/usr/bin/env python3
"""Readiness-driven PTY verification for Little Mester's managed TUI plugins.

This launches a private OpenCode v2.6.7 TUI and the plugin from this checkout.
Each confirmation path gets a fresh process so a failed transition cannot
contaminate later assertions. Before any scenario, the verifier proves the
plugin is ready through its production Ctrl+C-open / Esc-cancel behavior.

Usage:
    python3 scripts/verify-exit-confirm.py [repo-root]
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import termios
import tempfile
import time

try:
    import pexpect
except ImportError:  # pragma: no cover - environment guard
    sys.exit("pexpect is required: use /opt/venv/bin/python or `pip install pexpect`")

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
PLUGIN = str(ROOT / "agent/opencode/plugins/little-mester-exit-confirm")
LOGO_PLUGIN = str(ROOT / "agent/opencode/plugins/little-mester-logo")
CONFIG_HELPER_PATH = ROOT / "lib/vm/opencode-cli-config.py"
CONFIG_SPEC = importlib.util.spec_from_file_location("opencode_cli_config", CONFIG_HELPER_PATH)
if CONFIG_SPEC is None or CONFIG_SPEC.loader is None:
    sys.exit("could not load the repository OpenCode CLI config helper")
CONFIG_HELPER = importlib.util.module_from_spec(CONFIG_SPEC)
CONFIG_SPEC.loader.exec_module(CONFIG_HELPER)

DIALOG_TEXT = "Close Little Mester?"
PROMPT_TEXT = "ask anything"
LOGO_TEXT = "Made in Sheffield"
MAX_BUFFER_CHARS = 256 * 1024


class VerificationFailure(RuntimeError):
    """A bounded PTY state transition did not occur."""


class Driver:
    def __init__(self, home: str, native_cli_config: dict | None = None):
        workspace = os.path.join(home, "workspace")
        os.mkdir(workspace, 0o700)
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
        # Test the plugin in this checkout, not a possibly absent or stale
        # system installation at /etc/opencode/plugins.
        cli_config["plugins"] = [PLUGIN, LOGO_PLUGIN]
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        env.update({
            "HOME": home,
            "XDG_CONFIG_HOME": os.path.join(home, ".config"),
            "XDG_DATA_HOME": os.path.join(home, ".local/share"),
            "XDG_STATE_HOME": os.path.join(home, ".local/state"),
            "XDG_CACHE_HOME": os.path.join(home, ".cache"),
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "OPENCODE_CONFIG": server_config,
            "OPENCODE_CLI_CONFIG_CONTENT": json.dumps(cli_config),
        })
        self.log_path = os.path.join(home, "pty.log")
        self.log = open(self.log_path, "w", encoding="utf-8")  # noqa: SIM115
        self.buffer = ""
        self.mouse_tracking_enabled = False

        def disable_job_control_suspend() -> None:
            # Keep Ctrl+Z in the application input stream. A PTY without a
            # supervising shell has nowhere to `fg` a SIGTSTP-stopped job; the
            # default VSUSP behavior otherwise leaves the test process stopped
            # and tests kernel job control instead of OpenCode/plugin recovery.
            attributes = termios.tcgetattr(0)
            attributes[6][termios.VSUSP] = b"\x00"
            termios.tcsetattr(0, termios.TCSANOW, attributes)

        self.child = pexpect.spawn(
            OPENCODE_BINARY,
            ["--standalone", workspace],
            cwd=workspace,
            env=env,
            encoding="utf-8",
            codec_errors="replace",
            preexec_fn=disable_job_control_suspend,
            dimensions=(40, 120),
            timeout=20,
        )

    def _read(self, timeout: float = 0.2) -> None:
        try:
            data = self.child.read_nonblocking(size=65536, timeout=timeout)
        except pexpect.TIMEOUT:
            return
        except pexpect.EOF:
            return
        if data:
            self.buffer = (self.buffer + data)[-MAX_BUFFER_CHARS:]
            self.log.write(data)
            self.log.flush()

    def alive(self) -> bool:
        return self.child.isalive()

    def diagnostic(self, expected: str) -> str:
        return (
            f"expected={expected!r} alive={self.alive()} "
            f"exitstatus={self.child.exitstatus!r} signalstatus={self.child.signalstatus!r} "
            f"log={self.log_path} recent_pty={self.buffer[-1600:]!r}"
        )

    def wait_until(self, predicate, *, timeout: float, expected: str) -> None:
        deadline = time.monotonic() + timeout
        while True:
            if predicate():
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self.alive():
                raise VerificationFailure(self.diagnostic(expected))
            self._read(min(0.2, remaining))

    def wait_for_text(self, text: str, *, timeout: float = 10) -> None:
        self.wait_until(lambda: text in self.buffer, timeout=timeout,
                        expected=f"PTY output containing {text!r}")

    def wait_for_ready(self) -> None:
        self.wait_until(
            lambda: PROMPT_TEXT in self.buffer.lower(),
            timeout=30,
            expected="OpenCode prompt before production plugin readiness probe",
        )
        # This is a real rendered footer/portal marker from the managed logo
        # plugin, not a source-only assertion. It proves the artwork survives
        # loading alongside the exit-confirm plugin in the pinned TUI.
        self.wait_for_text(LOGO_TEXT, timeout=10)
        self.mouse_tracking_enabled = mouse_tracking_enabled(self.buffer)
        # This is not a test-only signal: it proves the checkout plugin's
        # production command registration is active and the dialog is usable.
        # Cancel it before the scenario so each test starts from a known state.
        self.buffer = ""
        self.ctrl("c")
        self.wait_for_text(DIALOG_TEXT)
        self.buffer = ""
        self.send("\x1b")
        self.wait_until(
            lambda: PROMPT_TEXT in self.buffer.lower(),
            timeout=10,
            expected="prompt restored after production readiness-probe cancellation",
        )

    def wait_for_prompt_ready(self, *, expected: str) -> None:
        """Wait for a freshly rendered empty prompt, not elapsed wall time."""
        self.wait_until(
            lambda: PROMPT_TEXT in self.buffer.lower(),
            timeout=10,
            expected=expected,
        )

    def send(self, text: str) -> None:
        self.child.send(text)

    def ctrl(self, key: str) -> None:
        self.child.sendcontrol(key)

    def wait_for_exit(self) -> None:
        self.wait_until(lambda: not self.alive(), timeout=10,
                        expected="OpenCode process exit after confirmation")

    def close(self) -> None:
        if self.child.isalive():
            self.child.close(force=True)
        self.log.close()


def mouse_tracking_enabled(buffer: str) -> bool:
    return any(sequence in buffer for sequence in
               ("\x1b[?1000h", "\x1b[?1002h", "\x1b[?1003h", "\x1b[?1006h"))


def open_dialog(driver: Driver) -> None:
    driver.ctrl("c")
    driver.wait_for_text(DIALOG_TEXT)


def run_case(label: str, scenario, *, native_cli_config: dict | None = None) -> bool:
    home = tempfile.mkdtemp(prefix="opencode-exit-confirm-")
    driver = None
    passed = False
    try:
        driver = Driver(home, native_cli_config)
        driver.wait_for_ready()
        scenario(driver)
        print(f"ok   {label}")
        passed = True
        return True
    except (OSError, pexpect.ExceptionPexpect, VerificationFailure, ValueError) as error:
        print(f"FAIL {label}: {error}")
        if driver is not None:
            print(f"     {driver.diagnostic(label)}")
        else:
            print(f"     private_test_home={home}")
        return False
    finally:
        if driver is not None:
            driver.close()
        if passed:
            shutil.rmtree(home, ignore_errors=True)


def main() -> int:
    global OPENCODE_BINARY
    OPENCODE_BINARY = os.environ.get("LM_OPENCODE_TEST_BINARY") or shutil.which("opencode")
    expected_version = os.environ.get("LM_OPENCODE_TEST_EXPECTED_VERSION", "2.6.7")
    expected_output = f"opencode v{expected_version}"
    if OPENCODE_BINARY is None:
        sys.exit(f"OpenCode {expected_output} is required on PATH")
    try:
        version = subprocess.run([OPENCODE_BINARY, "--version"], check=False,
                                 capture_output=True, text=True, timeout=5,
                                 env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    except (OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"could not verify pinned OpenCode version: {error}")
    if version.returncode != 0 or version.stdout.strip() != expected_output:
        sys.exit(f"OpenCode {expected_output} is required; refusing to test an unexpected binary")

    failures = []

    def basics(driver: Driver) -> None:
        if not driver.mouse_tracking_enabled:
            raise VerificationFailure(driver.diagnostic("default OpenCode mouse tracking"))
        driver.child.setwinsize(44, 132)
        if driver.child.getwinsize() != (44, 132):
            raise VerificationFailure(driver.diagnostic("PTY resize 44x132"))
        driver.ctrl("d")
        driver.buffer = ""
        driver.send("yq")
        driver.wait_for_text("yq")
        if not driver.alive():
            raise VerificationFailure(driver.diagnostic("TUI remains responsive after Ctrl+D"))
        driver.buffer = ""
        driver.send("\x1b[99;6u\x1b[118;6u")
        driver.send("modifier-probe")
        driver.wait_for_text("modifier-probe")
        if DIALOG_TEXT in driver.buffer:
            raise VerificationFailure(driver.diagnostic("Ctrl+Shift+C/V do not open exit dialog"))
        driver.buffer = ""
        driver.ctrl("z")
        # VSUSP is disabled only for this isolated PTY so Ctrl+Z is delivered
        # as an application key instead of stopping a process with no shell
        # available to foreground it. Do not use echoed text as proof of life.
        driver.ctrl("c")
        driver.wait_until(
            lambda: DIALOG_TEXT in driver.buffer,
            timeout=5,
            expected="exit-confirm dialog remains interactive after Ctrl+Z",
        )
        driver.buffer = ""
        driver.ctrl("c")
        driver.ctrl("u")
        driver.wait_for_prompt_ready(
            expected="empty prompt rendered after Ctrl+Z dialog cancellation and Ctrl+U",
        )
        driver.send("resumed-prompt-probe")
        driver.wait_for_text("resumed-prompt-probe")
        if not driver.alive():
            raise VerificationFailure(driver.diagnostic(
                "TUI remains responsive after Ctrl+Z dialog cancellation"))
        driver.buffer = ""

    failures.append(not run_case("default mouse tracking, resize, input, Ctrl+D, Ctrl+Z and CSI-u", basics))

    def check_mouse_enabled(driver: Driver) -> None:
        if not driver.mouse_tracking_enabled:
            raise VerificationFailure(driver.diagnostic("explicit native mouse=true tracking"))

    failures.append(not run_case("explicit native mouse=true preserves OpenCode capture",
                                 check_mouse_enabled, native_cli_config={"mouse": True}))

    def check_mouse_disabled(driver: Driver) -> None:
        if driver.mouse_tracking_enabled:
            raise VerificationFailure(driver.diagnostic("explicit native mouse=false releases capture"))

    failures.append(not run_case("explicit native mouse=false releases capture",
                                 check_mouse_disabled, native_cli_config={"mouse": False}))

    failures.append(not run_case("Ctrl+C opens confirmation dialog", open_dialog))

    def cancel_with(key: str) -> None:
        def scenario(driver: Driver) -> None:
            open_dialog(driver)
            driver.buffer = ""
            if key == "escape":
                driver.send("\x1b")
            elif key == "ctrl+c":
                driver.ctrl("c")
            else:
                driver.send(key)
            driver.wait_for_prompt_ready(
                expected=f"empty prompt rendered after dialog cancellation with {key}",
            )
            driver.send("cancel-probe")
            driver.wait_for_text("cancel-probe")
            if not driver.alive():
                raise VerificationFailure(driver.diagnostic(f"dialog cancellation with {key}"))
        return scenario

    failures.append(not run_case("Esc cancels and returns to responsive prompt", cancel_with("escape")))
    failures.append(not run_case("N cancels and returns to responsive prompt", cancel_with("n")))
    failures.append(not run_case("Ctrl+C cancels and returns to responsive prompt", cancel_with("ctrl+c")))

    def confirm_with(key: str):
        def scenario(driver: Driver) -> None:
            open_dialog(driver)
            driver.send(key)
            driver.wait_for_exit()
        return scenario

    failures.append(not run_case("Y confirms and exits", confirm_with("Y")))
    failures.append(not run_case("Q confirms and exits", confirm_with("Q")))

    failed = sum(failures)
    if failed:
        print(f"\n{failed} PTY scenario(s) failed; each failed case retained its private PTY log.")
        return 1
    print("\nAll readiness-driven exit-confirmation PTY checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
