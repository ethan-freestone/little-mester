#!/usr/bin/env python3
"""Run one bounded ChatGPT browser-auth TUI with an exact loopback callback."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import re
import selectors
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid
from urllib.parse import parse_qsl, urlsplit

_CALLBACK_LISTENER_SPEC = importlib.util.spec_from_file_location(
    "callback_listener", pathlib.Path(__file__).with_name("callback-listener.py")
)
if _CALLBACK_LISTENER_SPEC is None or _CALLBACK_LISTENER_SPEC.loader is None:
    raise RuntimeError("callback listener helper is unavailable")
_CALLBACK_LISTENER = importlib.util.module_from_spec(_CALLBACK_LISTENER_SPEC)
_CALLBACK_LISTENER_SPEC.loader.exec_module(_CALLBACK_LISTENER)

MAX_AUTH_URL_LENGTH = 8192
MAX_AUTH_OUTPUT_BYTES = 65536
MAX_FIELDS = 32
AUTHORIZATION_URL_PREFIX = b"https://auth.openai.com/oauth/authorize?"
URL_CHARACTERS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:/?&=._~%+-")
SSH_STOP_GRACE_SECONDS = 3
FORWARD_COMMAND_TIMEOUT_SECONDS = 5
CONTROL_SOCKET_LIMIT = 100
OWNER_RUNTIME_ROOT = pathlib.Path("/run/user")
SECRET_QUERY_KEYS = {"code", "access_token", "refresh_token", "id_token", "code_verifier"}
REQUIRED_QUERY_KEYS = {
    "client_id",
    "response_type",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge_method",
    "code_challenge",
    "id_token_add_organizations",
    "codex_cli_simplified_flow",
    "originator",
}
OPTIONAL_QUERY_KEYS = set()
BASE64URL_43 = re.compile(r"[A-Za-z0-9_-]{43}\Z")
CLIENT_ID = re.compile(r"[A-Za-z0-9._-]{1,256}\Z")
PINNED_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
_PORTAL_DBUS_ERROR_CATEGORIES = {
    "org.freedesktop.DBus.Error.AccessDenied": "access_denied",
    "org.freedesktop.DBus.Error.Disconnected": "disconnected",
    "org.freedesktop.DBus.Error.Failed": "dbus_failed",
    "org.freedesktop.DBus.Error.InvalidArgs": "invalid_request",
    "org.freedesktop.DBus.Error.NameHasNoOwner": "service_unavailable",
    "org.freedesktop.DBus.Error.NoReply": "no_reply",
    "org.freedesktop.DBus.Error.ServiceUnknown": "service_unavailable",
    "org.freedesktop.DBus.Error.Timeout": "timeout",
    "org.freedesktop.DBus.Error.TimedOut": "timeout",
    "org.freedesktop.DBus.Error.UnknownInterface": "unsupported_interface",
    "org.freedesktop.DBus.Error.UnknownMethod": "unsupported_method",
    "org.freedesktop.DBus.Error.UnknownObject": "request_not_found",
    "org.freedesktop.portal.Error.Failed": "portal_failed",
    "org.freedesktop.portal.Error.InvalidArgument": "invalid_request",
    "org.freedesktop.portal.Error.NotAllowed": "request_rejected",
}
_PORTAL_DBUS_ERROR_NAME = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\Z")
_PORTAL_DEFINITE_OPEN_REJECTIONS = frozenset({
    "org.freedesktop.DBus.Error.AccessDenied",
    "org.freedesktop.DBus.Error.InvalidArgs",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.UnknownInterface",
    "org.freedesktop.DBus.Error.UnknownMethod",
    "org.freedesktop.DBus.Error.UnknownObject",
    "org.freedesktop.portal.Error.InvalidArgument",
    "org.freedesktop.portal.Error.NotAllowed",
})


def _owner_session_bus_is_valid() -> bool:
    """Require the current owner identity and its canonical user-session bus."""
    try:
        owner_uid = os.geteuid()
        if owner_uid <= 0 or os.getuid() != owner_uid:
            return False
        runtime = OWNER_RUNTIME_ROOT / str(owner_uid)
        if os.environ.get("XDG_RUNTIME_DIR") != str(runtime):
            return False
        if os.environ.get("DBUS_SESSION_BUS_ADDRESS") != f"unix:path={runtime / 'bus'}":
            return False
        runtime_info = os.lstat(runtime)
        bus_info = os.lstat(runtime / "bus")
    except (OSError, TypeError, ValueError):
        return False
    return (
        stat.S_ISDIR(runtime_info.st_mode)
        and runtime_info.st_uid == owner_uid
        and stat.S_IMODE(runtime_info.st_mode) & 0o077 == 0
        and stat.S_ISSOCK(bus_info.st_mode)
        and bus_info.st_uid == owner_uid
    )


class AuthSessionError(Exception):
    """A deliberately sanitized browser-auth failure."""

    def __init__(self, message: str, status: int = 75):
        super().__init__(message)
        self.status = status


def _portal_dbus_error_name(error: BaseException) -> str | None:
    """Read a bounded symbolic D-Bus name, never free-form error text."""
    get_name = getattr(error, "get_dbus_name", None)
    if callable(get_name):
        try:
            name = get_name()
        except Exception:
            name = None
        if (type(name) is str and len(name) <= 128
                and _PORTAL_DBUS_ERROR_NAME.fullmatch(name)):
            return name
    name = getattr(error, "_dbus_error_name", None)
    if (type(name) is str and len(name) <= 128
            and _PORTAL_DBUS_ERROR_NAME.fullmatch(name)):
        return name
    return None


def _portal_error_category(error: BaseException) -> str:
    """Map portal/transport errors to fixed, safe diagnostic categories."""
    name = _portal_dbus_error_name(error)
    if name is not None:
        return _PORTAL_DBUS_ERROR_CATEGORIES.get(name, "dbus_error")
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, PermissionError):
        return "access_denied"
    if isinstance(error, OSError):
        return "transport_error"
    return "unclassified_error"


def _portal_open_error_is_definitive(error: BaseException) -> bool:
    """Whether a failed OpenURI call definitively returned before creating a request."""
    return _portal_dbus_error_name(error) in _PORTAL_DEFINITE_OPEN_REJECTIONS


def classify_missing_authorization(
    returncode: int | None,
    output_bytes: int,
    saw_auth_host: bool = False,
    saw_authorization_prefix: bool = False,
) -> int:
    """Return a safe reason code without retaining or exposing guest output."""
    if returncode not in (None, 0):
        return 78  # AUTH_PROCESS_EXIT
    if saw_auth_host and not saw_authorization_prefix:
        return 73  # AUTH_URL_INVALID: auth host appeared outside the exact URL prefix
    if saw_authorization_prefix:
        return 80  # AUTH_URL_INCOMPLETE: expected URL prefix, but no complete URL extracted
    return 71 if output_bytes == 0 else 72  # AUTH_URL_MISSING / AUTH_OUTPUT_UNEXPECTED


def _single_value_query(raw_query: str) -> dict[str, str]:
    try:
        fields = parse_qsl(
            raw_query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=MAX_FIELDS,
            encoding="utf-8",
            errors="strict",
        )
    except (UnicodeDecodeError, ValueError) as error:
        raise AuthSessionError("authorization URL query is malformed", 73) from error
    result = {}
    for key, value in fields:
        if key in result:
            raise AuthSessionError("authorization URL has duplicate query fields", 73)
        result[key] = value
    return result


def validate_authorization_url(raw_url: str) -> int:
    """Validate the reviewed OpenCode ChatGPT OAuth contract and callback port."""
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > MAX_AUTH_URL_LENGTH:
        raise AuthSessionError("authorization URL structure is invalid", 73)
    try:
        raw_url.encode("ascii")
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except (UnicodeEncodeError, ValueError) as error:
        raise AuthSessionError("authorization URL structure is invalid", 73) from error
    if (
        parsed.scheme != "https"
        or parsed.netloc != "auth.openai.com"
        or parsed.hostname != "auth.openai.com"
        or parsed_port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/oauth/authorize"
        or not parsed.query
        or parsed.fragment
        or any(ord(character) <= 0x20 or ord(character) >= 0x7F for character in raw_url)
    ):
        raise AuthSessionError("authorization URL endpoint is not approved", 73)

    query = _single_value_query(parsed.query)
    keys = set(query)
    if keys.intersection(SECRET_QUERY_KEYS):
        raise AuthSessionError("authorization URL contains callback credentials", 73)
    if not REQUIRED_QUERY_KEYS.issubset(keys) or keys - REQUIRED_QUERY_KEYS - OPTIONAL_QUERY_KEYS:
        raise AuthSessionError("authorization URL query shape is not approved", 73)
    if query.get("response_type") != "code":
        raise AuthSessionError("authorization response type is not approved", 73)
    if (query.get("scope") != "openid profile email offline_access"
            or query.get("id_token_add_organizations") != "true"
            or query.get("codex_cli_simplified_flow") != "true"
            or query.get("originator") != "opencode"):
        raise AuthSessionError("authorization parameters do not match the reviewed ChatGPT contract", 73)
    if query.get("client_id") != PINNED_CLIENT_ID or not CLIENT_ID.fullmatch(query.get("client_id", "")):
        raise AuthSessionError("authorization client identifier is invalid", 73)
    if (
        not BASE64URL_43.fullmatch(query.get("state", ""))
        or query.get("code_challenge_method") != "S256"
        or not BASE64URL_43.fullmatch(query.get("code_challenge", ""))
    ):
        raise AuthSessionError("OAuth state or PKCE shape is invalid", 73)

    redirect_values = [value for key, value in parse_qsl(parsed.query, keep_blank_values=True) if key == "redirect_uri"]
    if len(redirect_values) != 1:
        raise AuthSessionError("authorization callback URI must appear exactly once", 74)
    redirect_raw = redirect_values[0]
    try:
        redirect = urlsplit(redirect_raw)
        port = redirect.port
    except ValueError as error:
        raise AuthSessionError("authorization callback URI is invalid", 74) from error
    expected_redirects = {
        "http://localhost:1455/auth/callback": 1455,
        "http://localhost:1457/auth/callback": 1457,
    }
    if redirect_raw not in expected_redirects:
        raise AuthSessionError("authorization callback URI is unsupported", 74)
    if (
        redirect.hostname != "localhost"
        or redirect.username is not None
        or redirect.password is not None
        or redirect.path != "/auth/callback"
        or redirect.query
        or redirect.fragment
        or port != expected_redirects[redirect_raw]
    ):
        raise AuthSessionError("authorization callback URI is unsupported", 74)
    return expected_redirects[redirect_raw]


class AuthorizationOutputScanner:
    """Find one pinned CLI authorization URL and keep it out of retained output."""

    def __init__(self):
        self.pending = bytearray()
        self.auth_url: str | None = None
        self.callback_port: int | None = None
        self.fingerprint: bytes | None = None
        self.saw_auth_host = False
        self.saw_authorization_prefix = False
        self.detection_tail = b""

    def feed(self, data: bytes) -> tuple[bytes, int | None, bytes]:
        self.pending.extend(data)
        detection_window = self.detection_tail + data
        if b"auth.openai.com" in detection_window:
            self.saw_auth_host = True
        if AUTHORIZATION_URL_PREFIX in detection_window:
            self.saw_authorization_prefix = True
        self.detection_tail = detection_window[-len(AUTHORIZATION_URL_PREFIX) + 1 :]
        visible = bytearray()
        held = bytearray()
        first_port = None
        while True:
            start = self.pending.find(AUTHORIZATION_URL_PREFIX)
            if start < 0:
                # Keep the possible OSC 8 opener too, so the forward-ready
                # message cannot be inserted in the middle of a hyperlink.
                keep = len(AUTHORIZATION_URL_PREFIX) - 1 + len(b"\x1b]8;;")
                if len(self.pending) > keep:
                    portion = len(self.pending) - keep
                    destination = held if first_port is not None else visible
                    destination.extend(self.pending[:portion])
                    del self.pending[:portion]
                return bytes(visible), first_port, bytes(held)
            url_start = start
            if start >= len(b"\x1b]8;;") and self.pending[start - 5 : start] == b"\x1b]8;;":
                start -= 5
            if start:
                destination = held if first_port is not None else visible
                destination.extend(self.pending[:start])
                del self.pending[:start]
                url_start -= start
            else:
                url_start -= start
            url_end = url_start + len(AUTHORIZATION_URL_PREFIX)
            while url_end < len(self.pending) and self.pending[url_end] in URL_CHARACTERS:
                url_end += 1
            if url_end == len(self.pending):
                if url_end > MAX_AUTH_URL_LENGTH:
                    raise AuthSessionError("authorization URL exceeded its fixed bound", 73)
                return bytes(visible), first_port, bytes(held)
            if url_end > MAX_AUTH_URL_LENGTH:
                raise AuthSessionError("authorization URL exceeded its fixed bound", 73)
            if self.pending[url_end] not in b"\x1b\r\n\t ":
                raise AuthSessionError("authorization URL structure is invalid", 73)
            raw = bytes(self.pending[url_start:url_end])
            # Keep the first non-URL byte (usually OSC 8's ESC or a terminal
            # newline) with the held stream so the TUI hyperlink remains intact.
            release_end = url_end + 1
            if self.pending[url_end] == 0x1B and len(self.pending) > url_end + 1 and self.pending[url_end + 1] == ord("\\"):
                release_end += 1
            raw_with_delimiter = bytes(self.pending[:release_end])
            del self.pending[:release_end]
            try:
                url = raw.decode("ascii")
            except UnicodeDecodeError as error:
                raise AuthSessionError("authorization URL structure is invalid", 73) from error
            port = validate_authorization_url(url)
            fingerprint = hashlib.sha256(raw).digest()
            if self.auth_url is not None:
                if fingerprint != self.fingerprint:
                    raise AuthSessionError("a second or changed authorization attempt was refused", 79)
                destination = held if first_port is not None else visible
                destination.extend(raw_with_delimiter)
                continue
            self.auth_url = url
            self.callback_port = port
            self.fingerprint = fingerprint
            first_port = port
            held.extend(raw_with_delimiter)


def control_socket_arguments(
    ssh: str,
    control_path: str,
    operation: str,
    callback_port: int,
    ssh_port: int,
    identity_file: str,
    known_hosts: str,
) -> list[str]:
    """Build the only permitted forwarding operation: one literal-loopback -L."""
    if operation not in {"forward", "cancel"}:
        raise AuthSessionError("unsupported SSH control operation")
    if not isinstance(callback_port, int) or not 1024 <= callback_port <= 65535:
        raise AuthSessionError("callback port is outside the approved range")
    if not isinstance(ssh_port, int) or not 1024 <= ssh_port <= 65535:
        raise AuthSessionError("SSH control port is invalid")
    if not os.path.isabs(control_path) or len(os.fsencode(control_path)) >= CONTROL_SOCKET_LIMIT:
        raise AuthSessionError("SSH control socket path is invalid")
    # The pinned provider uses server.listen(port, "localhost") in the guest.
    # The host-side listener remains explicitly IPv4-loopback-only.
    forward = f"127.0.0.1:{callback_port}:localhost:{callback_port}"
    return [
        ssh,
        "-F",
        "/dev/null",
        "-S",
        control_path,
        "-O",
        operation,
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ProxyJump=none",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "LogLevel=ERROR",
        "-L",
        forward,
        "-i",
        identity_file,
        "-p",
        str(ssh_port),
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "mester@127.0.0.1",
    ]


def run_control_command(command: list[str], timeout_seconds: float = FORWARD_COMMAND_TIMEOUT_SECONDS) -> bool:
    """Run a short OpenSSH control request with a hard deadline and no output capture."""
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds,
            check=False,
            close_fds=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _private_json(path: pathlib.Path, value: dict) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, separators=(",", ":"))
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def _record_process_identity(path: pathlib.Path, process: subprocess.Popen) -> None:
    try:
        proc = pathlib.Path(f"/proc/{process.pid}")
        actual_exe = os.path.realpath(proc / "exe")
        argv = [os.fsdecode(item) for item in (proc / "cmdline").read_bytes().split(b"\0") if item]
        fields = (proc / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
        start_time = fields[19]
    except (OSError, IndexError) as error:
        raise AuthSessionError("could not record the owned SSH process") from error
    _private_json(
        path,
        {"pid": process.pid, "start_time": start_time, "exe": actual_exe, "argv": argv},
    )


def _write_port(path: pathlib.Path, port: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as stream:
        stream.write(f"{port}\n")
        stream.flush()
        os.fsync(stream.fileno())


def listener_absent(port: int) -> bool:
    """Prove no TCP listener can accept the exact host-loopback port."""
    return _CALLBACK_LISTENER.listener_absent(port)


class BrowserAuthSession:
    """Supervise one interactive OpenCode session and its single callback forward."""

    def __init__(self, args):
        self.args = args
        self.ssh_process: subprocess.Popen | None = None
        self.tty_fd: int | None = None
        self.output_selector = selectors.DefaultSelector()
        self.scanner = AuthorizationOutputScanner()
        self.callback_port: int | None = None
        self.forward_attempted = False
        self.forward_installed = False
        self.listener_was_available = False
        self.listener_verified_closed = True
        self.ipv6_guard: socket.socket | None = None
        self.deadline: float | None = None
        self.auth_process_completed = False
        self.portal_cleanup_failed = False
        self.portal_request_state = "not_started"
        self.portal_cleanup_state = "not_needed"
        self.portal_diagnostics: list[str] = []
        self.output_bytes = 0
        self.signal_received: int | None = None
        self.status = 1
        self.failure: str | None = None
        self.cleanup_failures: list[str] = []
        self.identity_path = pathlib.Path(args.ssh_identity)
        self.port_path = pathlib.Path(args.callback_port_file)
        self.socket_path = pathlib.Path(args.control_socket)
        self.proof_path = pathlib.Path(args.proof_file)
        self.run_dir = pathlib.Path(args.run_dir)

    def _signal(self, signum, _frame):
        self.signal_received = signum

    def _optional_tty(self):
        try:
            self.tty_fd = os.dup(0)
        except OSError:
            self.tty_fd = None
        if self.tty_fd is not None and not os.isatty(self.tty_fd):
            os.close(self.tty_fd)
            self.tty_fd = None
        if self.tty_fd is None:
            try:
                self.tty_fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
            except OSError:
                self.tty_fd = None

    def _remote_command(self) -> str:
        if getattr(self.args, "persistent_parent", False):
            return "exec /usr/local/libexec/lm-opencode-auth"
        directory = self.args.guest_auth_dir
        if not re.fullmatch(r"/tmp/mester-v3-auth-[A-Za-z0-9-]{1,80}", directory):
            raise AuthSessionError("temporary guest browser path is invalid")
        values = {
            "auth_dir": directory,
            "path": directory + ":/usr/local/bin",
        }
        return (
            "set -eu; "
            f"auth_dir={shlex.quote(values['auth_dir'])}; "
            "cleanup(){ /bin/rm -rf -- \"$auth_dir\"; }; "
            "trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' HUP TERM; "
            f"PATH={shlex.quote(values['path'])}; export PATH; "
            "for opener in xdg-open gio sensible-browser firefox chromium chromium-browser; do "
            "command -v \"$opener\" >/dev/null 2>&1 && exit 126; done; "
            "cd /workspace; "
            "/usr/bin/env -i "
            "HOME=/home/mester "
            f"PATH={shlex.quote(values['path'])} "
            "TERM=xterm-256color LANG=C.UTF-8 "
            "XDG_DATA_HOME=/home/mester/.local/share "
            "XDG_CONFIG_HOME=/home/mester/.config "
            "HTTP_PROXY=http://10.0.2.100:3128 HTTPS_PROXY=http://10.0.2.100:3128 "
            "http_proxy=http://10.0.2.100:3128 https_proxy=http://10.0.2.100:3128 "
            "NO_PROXY=localhost,127.0.0.1,10.0.2.100 no_proxy=localhost,127.0.0.1,10.0.2.100 "
            "/usr/local/bin/opencode auth login openai --method chatgpt-browser"
        )

    def _ssh_command(self) -> list[str]:
        if len(os.fsencode(self.socket_path)) >= CONTROL_SOCKET_LIMIT:
            raise AuthSessionError("SSH control socket path is too long")
        if self.socket_path.exists() or self.socket_path.is_symlink():
            raise AuthSessionError("SSH control socket path already exists")
        return [
            self.args.ssh,
            "-F",
            "/dev/null",
            "-M",
            "-S",
            str(self.socket_path),
            "-T",
            "-o",
            "ControlMaster=yes",
            "-o",
            "ControlPersist=no",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.args.known_hosts}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "ProxyCommand=none",
            "-o",
            "ProxyJump=none",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "LogLevel=ERROR",
            "-i",
            self.args.identity_file,
            "-p",
            str(self.args.ssh_port),
            "mester@127.0.0.1",
            self._remote_command(),
        ]

    def _write_tty(self, data: bytes) -> None:
        if self.tty_fd is None:
            return
        view = memoryview(data)
        while view:
            try:
                written = os.write(self.tty_fd, view)
            except InterruptedError:
                continue
            if written <= 0:
                raise AuthSessionError("interactive terminal output failed")
            view = view[written:]

    def _install_forward(self, port: int) -> None:
        if self.forward_attempted:
            raise AuthSessionError("only one callback forward is permitted")
        self.callback_port = port
        self.listener_verified_closed = False
        # Reserve the browser's other localhost family before the IPv4 SSH
        # forward is installed. This non-listening guard forces fast IPv6
        # refusal so clients can retry the approved IPv4 callback path.
        self._reserve_ipv6_localhost(port)
        if not listener_absent(port):
            raise AuthSessionError("the exact host-loopback callback port is already occupied", 77)
        self.listener_was_available = True
        self.forward_attempted = True
        self.callback_port = port
        command = control_socket_arguments(
            self.args.ssh,
            str(self.socket_path),
            "forward",
            port,
            self.args.ssh_port,
            self.args.identity_file,
            self.args.known_hosts,
        )
        if not run_control_command(command):
            raise AuthSessionError("exact loopback callback forward could not be created", 77)
        self.forward_installed = True
        self.listener_verified_closed = False
        if not self._loopback_forward_ready(port):
            raise AuthSessionError("verified localhost callback forward did not become ready", 77)
        _write_port(self.port_path, port)
        self._write_tty(b"\r\nVerified localhost callback forward is ready; opening the owner browser.\r\n")

    def _loopback_forward_ready(self, port: int) -> bool:
        try:
            addresses = socket.getaddrinfo("localhost", port, type=socket.SOCK_STREAM)
            if not addresses or any(
                not ipaddress.ip_address(item[4][0].split("%", 1)[0]).is_loopback
                for item in addresses
            ):
                return False
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
            return not listener_absent(port) and self._owned_ssh_process()
        except (OSError, ValueError):
            return False

    def _reserve_ipv6_localhost(self, port: int) -> None:
        try:
            addresses = socket.getaddrinfo("localhost", port, type=socket.SOCK_STREAM)
        except OSError as error:
            raise AuthSessionError("localhost resolution could not be verified", 77) from error
        if not any(
            family == socket.AF_INET6
            and ipaddress.ip_address(address[0].split("%", 1)[0]) == ipaddress.IPv6Address("::1")
            for family, _kind, _protocol, _canonical, address in addresses
        ):
            return
        guard = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            guard.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            guard.bind(("::1", port))
        except OSError as error:
            guard.close()
            raise AuthSessionError("IPv6 localhost callback collision could not be excluded", 77) from error
        self.ipv6_guard = guard

    def _owned_ssh_process(self) -> bool:
        process = self.ssh_process
        if process is None or process.poll() is not None:
            return False
        try:
            proc = pathlib.Path(f"/proc/{process.pid}")
            fields = (proc / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
            identity = json.loads(self.identity_path.read_text(encoding="utf-8"))
            return (
                int(identity["pid"]) == process.pid
                and identity["start_time"] == fields[19]
                and identity["exe"] == os.path.realpath(proc / "exe")
            )
        except (OSError, ValueError, KeyError, IndexError):
            return False

    def _check_auth_abort(self, deadline: float | None = None) -> bool:
        if self.signal_received is not None:
            raise AuthSessionError(
                "interactive browser authentication was cancelled", 128 + self.signal_received
            )
        auth_deadline = deadline if deadline is not None else self.deadline
        if auth_deadline is not None and time.monotonic() >= auth_deadline:
            raise AuthSessionError("browser authentication exceeded its fixed wait period", 124)
        ssh_process = getattr(self, "ssh_process", None)
        if ssh_process is not None and ssh_process.poll() is not None:
            self.auth_process_completed = True
            return True
        return False

    def _assert_auth_live(self, deadline: float | None = None) -> None:
        if self._check_auth_abort(deadline):
            return
        ready = self.callback_port is not None and self._loopback_forward_ready(self.callback_port)
        # The readiness probe can block while signals or process completion
        # arrive; recheck after it and immediately before portal/fallback use.
        if self._check_auth_abort(deadline):
            return
        if not ready:
            # The SSH master may close its callback socket just before the
            # child process is reaped after successful callback delivery.
            # Allow that already-started completion to surface before calling
            # it a lost forward; a still-live process remains a hard failure.
            settle_deadline = time.monotonic() + 0.1
            while time.monotonic() < settle_deadline:
                if self._check_auth_abort(deadline):
                    return
                time.sleep(0.01)
            # Completion or cancellation may arrive during the last sleep.
            if self._check_auth_abort(deadline):
                return
            raise AuthSessionError("browser opening refused because the callback forward is no longer verified", 77)

    def _record_portal_diagnostic(self, operation: str, category: str,
                                  error_name: str | None = None,
                                  request_state: str | None = None) -> None:
        """Retain only fixed operation/category labels for owner-facing diagnostics."""
        if operation not in {"OpenURI", "Close", "Response", "wait", "setup"}:
            operation = "setup"
        allowed_categories = {
            "access_denied", "completed", "dbus_error", "dbus_failed", "disconnected",
            "invalid_request", "invalid_response", "no_reply", "nonexistent",
            "portal_failed", "request_rejected", "request_unverified",
            "response_timeout", "service_unavailable", "session_bus_unavailable",
            "session_identity_mismatch", "session_identity_unverified", "timeout",
            "transport_error", "unclassified_error", "unsupported_interface",
            "unsupported_method", "user_cancelled",
        }
        if category not in allowed_categories:
            category = "unclassified_error"
        diagnostics = getattr(self, "portal_diagnostics", None)
        if not isinstance(diagnostics, list):
            diagnostics = []
            self.portal_diagnostics = diagnostics
        item = f"operation={operation} category={category}"
        if error_name in _PORTAL_DBUS_ERROR_CATEGORIES:
            item += f" name={error_name}"
        if request_state in {
                "closed", "completed", "completed_with_error",
                "completed_with_unknown_response", "connecting", "handle_unverified",
                "not_started", "not_submitted", "nonexistent", "pending", "rejected",
                "submission_unknown", "timed_out", "unavailable"}:
            item += f" request_state={request_state}"
        if item not in diagnostics and len(diagnostics) < 4:
            diagnostics.append(item)

    def _open_portal(self, url: str, deadline: float | None = None) -> bool:
        """Ask the invoking owner's desktop portal to open one validated URL."""
        self.portal_request_state = "connecting"
        self.portal_cleanup_state = "not_needed"
        self._assert_auth_live(deadline)
        if self.auth_process_completed:
            self.portal_request_state = "not_submitted"
            return False
        if not _owner_session_bus_is_valid():
            self.portal_request_state = "unavailable"
            self._record_portal_diagnostic("setup", "session_bus_unavailable")
            return False
        try:
            import dbus
            from dbus.mainloop.glib import DBusGMainLoop
            from gi.repository import GLib

            DBusGMainLoop(set_as_default=True)
            bus = dbus.SessionBus()
            unique_name = bus.get_unique_name()
            if not unique_name.startswith(":"):
                self.portal_request_state = "unavailable"
                self._record_portal_diagnostic("setup", "session_identity_unverified")
                return False
            owner_uid = os.geteuid()
            try:
                bus_uid = int(bus.get_unix_user(unique_name))
            except Exception:
                self.portal_request_state = "unavailable"
                self._record_portal_diagnostic("setup", "session_identity_unverified")
                return False
            if bus_uid != owner_uid:
                self.portal_request_state = "unavailable"
                self._record_portal_diagnostic("setup", "session_identity_mismatch")
                return False
            token = "mester_auth_" + uuid.uuid4().hex
            response = {"code": None}
            loop = GLib.MainLoop()

            def on_response(code, _results):
                response_code = int(code)
                response["code"] = response_code
                if response_code == 0:
                    self.portal_request_state = "completed"
                    self.portal_cleanup_state = "completed"
                elif response_code == 1:
                    self.portal_request_state = "rejected"
                    self.portal_cleanup_state = "completed"
                    self._record_portal_diagnostic("Response", "user_cancelled")
                elif response_code == 2:
                    self.portal_request_state = "completed_with_error"
                    self.portal_cleanup_state = "completed"
                    self._record_portal_diagnostic("Response", "portal_failed")
                else:
                    self.portal_request_state = "completed_with_unknown_response"
                    self.portal_cleanup_state = "completed"
                    self._record_portal_diagnostic("Response", "invalid_response")
                loop.quit()

            sender = unique_name[1:].replace(".", "_")
            expected_path = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"
            receiver = bus.add_signal_receiver(
                on_response,
                signal_name="Response",
                dbus_interface="org.freedesktop.portal.Request",
                path=expected_path,
            )
            open_attempted = False
            request_handle_confirmed = False
            submission_rejected = False
            handle_unverified = False
            wait_timed_out = False
            abort = {"error": None}

            def monitor_session():
                try:
                    self._assert_auth_live(deadline)
                except AuthSessionError as error:
                    abort["error"] = error
                    loop.quit()
                    return False
                if getattr(self, "auth_process_completed", False):
                    abort["completed"] = True
                    loop.quit()
                    return False
                return True

            def portal_timeout():
                nonlocal wait_timed_out
                wait_timed_out = True
                loop.quit()
                return False

            def close_pending_request():
                if not open_attempted:
                    return
                if response["code"] is not None:
                    self.portal_cleanup_state = "completed"
                    return
                if handle_unverified:
                    self.portal_cleanup_failed = True
                    self.portal_cleanup_state = "unproved"
                    self._record_portal_diagnostic("Close", "request_unverified")
                    return
                try:
                    # Never send Close to a portal-selected object path. The
                    # token-derived path is the only request identity we own.
                    bus.call_blocking(
                        "org.freedesktop.portal.Desktop",
                        expected_path,
                        "org.freedesktop.portal.Request",
                        "Close",
                        "",
                        (),
                        timeout=2,
                    )
                except Exception as error:
                    category = _portal_error_category(error)
                    # The standard Request interface returns its object handle
                    # only from a successful OpenURI reply. UnknownObject proves
                    # absence after that confirmed handle or a definitive
                    # submission rejection. UnknownMethod is *not* a general
                    # absence signal; accept it only after a definitive
                    # rejection, when OpenURI returned no request handle.
                    if ((category == "request_not_found"
                         and (request_handle_confirmed or submission_rejected))
                            or (category == "unsupported_method" and submission_rejected
                                and not request_handle_confirmed)):
                        self.portal_request_state = "nonexistent"
                        self.portal_cleanup_state = "absent"
                        self._record_portal_diagnostic(
                            "Close", "nonexistent", _portal_dbus_error_name(error),
                            request_state=self.portal_request_state)
                        return
                    self.portal_cleanup_failed = True
                    self.portal_cleanup_state = "unproved"
                    self._record_portal_diagnostic(
                        "Close", category, _portal_dbus_error_name(error),
                        self.portal_request_state)
                    return
                if wait_timed_out:
                    self.portal_request_state = "timed_out"
                    self.portal_cleanup_state = "closed_after_timeout"
                    self._record_portal_diagnostic(
                        "Close", "completed", request_state=self.portal_request_state)
                else:
                    self.portal_request_state = "closed"
                    self.portal_cleanup_state = "closed"
                    self._record_portal_diagnostic(
                        "Close", "completed", request_state=self.portal_request_state)

            try:
                self._assert_auth_live(deadline)
                if self.auth_process_completed:
                    self.portal_request_state = "not_submitted"
                    return False
                open_args = (
                    "",
                    url,
                    dbus.Dictionary({"handle_token": dbus.String(token, variant_level=1)}, signature="sv"),
                )
                if self._check_auth_abort(deadline):
                    self.portal_request_state = "not_submitted"
                    return False
                if self.auth_process_completed:
                    self.portal_request_state = "not_submitted"
                    return False
                auth_deadline = deadline if deadline is not None else self.deadline
                call_timeout = 5.0
                if auth_deadline is not None:
                    # Reserve scheduling/marshalling headroom so the D-Bus
                    # timeout cannot extend beyond the caller's deadline.
                    remaining = auth_deadline - time.monotonic() - 0.05
                    if remaining <= 0:
                        raise AuthSessionError("browser authentication deadline is too close for portal submission", 124)
                    call_timeout = min(call_timeout, remaining)
                # No readiness, bus lookup, or argument construction follows
                # this deadline calculation; submit immediately with the
                # remaining-budget timeout.
                open_attempted = True
                try:
                    returned_path = bus.call_blocking(
                        "org.freedesktop.portal.Desktop",
                        "/org/freedesktop/portal/desktop",
                        "org.freedesktop.portal.OpenURI",
                        "OpenURI",
                        "ssa{sv}",
                        open_args,
                        timeout=call_timeout,
                    )
                except Exception as error:
                    category = _portal_error_category(error)
                    submission_rejected = _portal_open_error_is_definitive(error)
                    self.portal_request_state = (
                        "rejected" if submission_rejected else "submission_unknown")
                    self._record_portal_diagnostic(
                        "OpenURI", category, _portal_dbus_error_name(error),
                        self.portal_request_state)
                    return False

                returned_path = str(returned_path)
                if returned_path != expected_path:
                    handle_unverified = True
                    self.portal_request_state = "handle_unverified"
                    self.portal_cleanup_failed = True
                    self.portal_cleanup_state = "unproved"
                    self._record_portal_diagnostic("OpenURI", "request_unverified")
                    raise AuthSessionError("desktop portal returned an unexpected request handle", 77)
                request_handle_confirmed = True
                self.portal_request_state = "pending"
                self._assert_auth_live(deadline)
                if self.auth_process_completed:
                    return False
                if response["code"] is None:
                    timeout_ms = 15000
                    if auth_deadline is not None:
                        timeout_ms = min(timeout_ms, max(1, int((auth_deadline - time.monotonic()) * 1000)))
                    session_source = GLib.timeout_add(100, monitor_session)
                    timeout_source = GLib.timeout_add(timeout_ms, portal_timeout)
                    try:
                        loop.run()
                    finally:
                        GLib.source_remove(session_source)
                        GLib.source_remove(timeout_source)
                if abort["error"] is not None:
                    raise abort["error"]
                if abort.get("completed"):
                    return False
                if response["code"] is None:
                    if wait_timed_out:
                        self.portal_request_state = "timed_out"
                        self._record_portal_diagnostic("wait", "response_timeout")
                    return False
            finally:
                try:
                    receiver.remove()
                finally:
                    close_pending_request()
            return response["code"] == 0
        except AuthSessionError:
            raise
        except Exception as error:
            self.portal_request_state = "unavailable"
            self._record_portal_diagnostic(
                "setup", _portal_error_category(error), _portal_dbus_error_name(error))
            return False

    def _portal_or_manual(self, url: str, deadline: float | None = None) -> None:
        validate_authorization_url(url)
        opened = self._open_portal(url, deadline)
        self._check_auth_abort(deadline)
        if getattr(self, "auth_process_completed", False):
            return
        if getattr(self, "portal_cleanup_failed", False):
            raise AuthSessionError("pending desktop portal request could not be closed", 77)
        if opened:
            self._assert_auth_live(deadline)
            if getattr(self, "auth_process_completed", False):
                return
            self._write_tty(
                b"Owner browser opened through the desktop portal. Complete ChatGPT consent; this stage continues automatically.\r\n"
            )
            return
        if self.tty_fd is not None:
            self._assert_auth_live(deadline)
            if getattr(self, "auth_process_completed", False):
                return
            copied = self._copy_url_to_clipboard(url)
            self._assert_auth_live(deadline)
            fallback = (
                "\r\nDesktop browser portal unavailable or declined; manual fallback: open this validated URL in the host browser:\r\n"
                + url + "\r\n"
                + ("The validated URL was copied to the host clipboard.\r\n" if copied
                   else "Clipboard tools were unavailable; copy the URL manually.\r\n")
                + "\r\n"
            )
            self._write_tty(fallback.encode("ascii"))
        else:
            self.status = 76
            raise AuthSessionError(
                "desktop browser portal unavailable and no interactive manual fallback is available", 76
            )

    def _copy_url_to_clipboard(self, url: str) -> bool:
        """Copy only a validated authorization URL through a fixed host clipboard tool."""
        try:
            validate_authorization_url(url)
            payload = url.encode("ascii", "strict")
        except (AuthSessionError, ValueError, UnicodeError):
            return False
        for command in (
            ("/usr/bin/wl-copy", ()),
            ("/usr/bin/xclip", ("-selection", "clipboard")),
            ("/usr/bin/xsel", ("--clipboard", "--input")),
        ):
            executable, args = command
            if not os.path.isfile(executable) or not os.access(executable, os.X_OK):
                continue
            try:
                result = subprocess.run([executable, *args], input=payload,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=2, check=False)
            except (OSError, subprocess.SubprocessError):
                continue
            if result.returncode == 0:
                return True
        return False

    def _start_ssh(self) -> None:
        command = self._ssh_command()
        self.ssh_process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            close_fds=True,
            bufsize=0,
        )
        _record_process_identity(self.identity_path, self.ssh_process)
        if self.ssh_process.stdout is None:
            raise AuthSessionError("interactive SSH output is unavailable")
        os.set_blocking(self.ssh_process.stdout.fileno(), False)
        self.output_selector.register(self.ssh_process.stdout, selectors.EVENT_READ)

    def _run_ui(self) -> None:
        assert self.ssh_process is not None and self.ssh_process.stdout is not None
        deadline = time.monotonic() + self.args.timeout_seconds
        self.deadline = deadline
        output_fd = self.ssh_process.stdout.fileno()
        while True:
            if self.signal_received is not None:
                self.status = 128 + self.signal_received
                self.failure = "interactive browser authentication was cancelled"
                return
            if time.monotonic() >= deadline:
                self.status = 124
                self.failure = "browser authentication exceeded its fixed wait period"
                return
            if self.ssh_process.poll() is not None and not self.output_selector.get_map():
                self.status = self.ssh_process.returncode
                break
            wait = min(0.1, max(0.0, deadline - time.monotonic()))
            for key, _ in self.output_selector.select(wait):
                try:
                    chunk = os.read(key.fd, 16384)
                except BlockingIOError:
                    continue
                if not chunk:
                    self.output_selector.unregister(key.fileobj)
                    continue
                self.output_bytes += len(chunk)
                if self.output_bytes > self.args.output_limit:
                    self.status = 125
                    self.failure = "interactive guest output exceeded its fixed byte limit"
                    return
                _visible, port, _held = self.scanner.feed(chunk)
                if port is not None:
                    self._install_forward(port)
                    if not self._owned_ssh_process():
                        raise AuthSessionError("browser opening refused because SSH ownership is unverified", 77)
                    self._portal_or_manual(self.scanner.auth_url, deadline)
        if self.scanner.auth_url is None:
            self.status = classify_missing_authorization(
                self.ssh_process.returncode if self.ssh_process is not None else None,
                self.output_bytes,
                self.scanner.saw_auth_host,
                self.scanner.saw_authorization_prefix,
            )
            self.failure = "authorization diagnostics: no approved URL observed"
        elif (
            self.ssh_process is not None
            and self.ssh_process.returncode not in (None, 0, 130)
            and self.status == self.ssh_process.returncode
        ):
            self.status = 78
            self.failure = "authorization diagnostics: guest authentication process exited before completion"

    def _control(self, operation: str, port: int) -> bool:
        command = control_socket_arguments(
            self.args.ssh,
            str(self.socket_path),
            operation,
            port,
            self.args.ssh_port,
            self.args.identity_file,
            self.args.known_hosts,
        )
        return run_control_command(command)

    def _stop_ssh(self) -> bool:
        process = self.ssh_process
        if process is None:
            return True
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=SSH_STOP_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=SSH_STOP_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    return False
        try:
            process.wait(timeout=0)
        except subprocess.TimeoutExpired:
            return False
        if self.ssh_process.stdout is not None:
            try:
                self.output_selector.unregister(self.ssh_process.stdout)
            except (KeyError, ValueError):
                pass
            self.ssh_process.stdout.close()
        return True

    def _cleanup(self) -> bool:
        if self.portal_cleanup_failed:
            self.cleanup_failures.append("desktop portal request close was not proved")
        if self.forward_attempted and self.callback_port is not None and self.ssh_process is not None:
            if self.ssh_process.poll() is None:
                # A cancel failure is tolerated only if the master is then stopped
                # and the exact host port is independently proven closed.
                try:
                    self._control("cancel", self.callback_port)
                except (OSError, subprocess.SubprocessError):
                    pass
        try:
            ssh_stopped = self._stop_ssh()
        except (OSError, subprocess.SubprocessError):
            ssh_stopped = False
        if not ssh_stopped:
            self.cleanup_failures.append("SSH forwarding process stop was not proved")
        if self.callback_port is not None:
            if self.forward_installed or (self.forward_attempted and self.listener_was_available):
                try:
                    self.listener_verified_closed = listener_absent(self.callback_port)
                except OSError:
                    self.listener_verified_closed = False
                if not self.listener_verified_closed:
                    self.cleanup_failures.append("callback listener absence was not proved")
            elif not self.listener_was_available:
                self.listener_verified_closed = False
                self.cleanup_failures.append("callback listener was not safely claimed")
            elif self.ssh_process is None or self.ssh_process.poll() is not None:
                # ExitOnForwardFailure means an unsuccessful install never owns
                # a listener; the control master is now absent as an extra check.
                self.listener_verified_closed = True
        try:
            socket_present = self.socket_path.exists() or self.socket_path.is_symlink()
        except OSError:
            socket_present = True
            self.cleanup_failures.append("SSH control socket state could not be inspected")
        if socket_present:
            try:
                info = os.lstat(self.socket_path)
                if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid():
                    self.socket_path.unlink()
                else:
                    self.cleanup_failures.append("SSH control socket identity was unsafe")
            except OSError:
                self.cleanup_failures.append("SSH control socket removal failed")
        try:
            if self.socket_path.exists() or self.socket_path.is_symlink():
                self.cleanup_failures.append("SSH control socket remains")
        except OSError:
            self.cleanup_failures.append("SSH control socket absence was not proved")
        if self.ipv6_guard is not None:
            try:
                self.ipv6_guard.close()
                self.ipv6_guard = None
            except OSError:
                self.cleanup_failures.append("IPv6 callback guard close failed")
        try:
            identity_present = self.identity_path.exists() or self.identity_path.is_symlink()
        except OSError:
            identity_present = True
            self.cleanup_failures.append("SSH identity state could not be inspected")
        if identity_present:
            if self.ssh_process is None or self.ssh_process.poll() is not None:
                try:
                    self.identity_path.unlink()
                except OSError:
                    self.cleanup_failures.append("SSH identity removal failed")
            else:
                self.cleanup_failures.append("SSH identity retained because process stop was not proved")
        return not self.cleanup_failures

    def _write_proof(self, clean: bool) -> None:
        proof = {
            "version": 1,
            "ssh_stopped": bool(self.ssh_process is None or self.ssh_process.poll() is not None),
            "control_socket_absent": not self.socket_path.exists() and not self.socket_path.is_symlink(),
            "listener_verified_closed": self.listener_verified_closed,
            "cleanup_complete": clean,
        }
        _private_json(self.proof_path, proof)

    def _report_outcome(self, clean: bool) -> int:
        if not clean and not self.cleanup_failures:
            self.cleanup_failures.append("cleanup state was not proved")
        if self.cleanup_failures:
            self.status = self.status or 1
        for diagnostic in getattr(self, "portal_diagnostics", ()):
            print("browser authentication portal: " + diagnostic, file=sys.stderr)
        if self.failure:
            print(f"browser authentication failed: {self.failure}", file=sys.stderr)
        if self.cleanup_failures:
            details = "; ".join(dict.fromkeys(self.cleanup_failures))
            print("browser authentication cleanup could not be proved: " + details,
                  file=sys.stderr)
        elif not self.failure and self.status == 0:
            print("BROWSER_AUTH_COMPLETE")
        return int(self.status or 0)

    def run(self) -> int:
        old_handlers = {}
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            old_handlers[signum] = signal.signal(signum, self._signal)
        clean = False
        try:
            self._optional_tty()
            self._write_tty(b"Starting pinned OpenCode ChatGPT browser authorization.\r\n")
            self._start_ssh()
            self._run_ui()
        except AuthSessionError as error:
            self.failure = str(error)
            self.status = error.status
        except (OSError, ValueError, subprocess.SubprocessError):
            self.failure = "browser authentication failed safely"
            self.status = 1
        finally:
            try:
                clean = self._cleanup()
            except (OSError, subprocess.SubprocessError):
                clean = False
                self.cleanup_failures.append("browser authentication cleanup raised an I/O failure")
            if self.tty_fd is not None:
                try:
                    os.close(self.tty_fd)
                except OSError:
                    self.cleanup_failures.append("interactive terminal close failed")
                self.tty_fd = None
            try:
                self.output_selector.close()
            except OSError:
                self.cleanup_failures.append("guest output selector close failed")
            for signum, handler in old_handlers.items():
                try:
                    signal.signal(signum, handler)
                except (OSError, ValueError):
                    self.cleanup_failures.append("signal handler restoration failed")
            clean = clean and not self.cleanup_failures
            try:
                self._write_proof(clean)
            except OSError:
                clean = False
                self.cleanup_failures.append("cleanup proof file could not be written")
        return self._report_outcome(clean)


def _arguments(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--ssh", required=True)
    parser.add_argument("--ssh-port", required=True, type=int)
    parser.add_argument("--identity-file", required=True)
    parser.add_argument("--known-hosts", required=True)
    parser.add_argument("--control-socket", required=True)
    parser.add_argument("--ssh-identity", required=True)
    parser.add_argument("--callback-port-file", required=True)
    parser.add_argument("--proof-file", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--guest-auth-dir", required=True)
    parser.add_argument("--persistent-parent", action="store_true")
    parser.add_argument("--timeout-seconds", required=True, type=int)
    parser.add_argument("--output-limit", required=True, type=int)
    args = parser.parse_args(argv)
    if not 1024 <= args.ssh_port <= 65535 or not 1 <= args.timeout_seconds <= 1200:
        parser.error("SSH port or auth deadline is outside its fixed bounds")
    if not 1024 <= args.output_limit <= MAX_AUTH_OUTPUT_BYTES:
        parser.error("auth output limit is outside its fixed bound")
    run_dir = pathlib.Path(args.run_dir)
    if not run_dir.is_dir() or run_dir.is_symlink() or run_dir.stat().st_uid != os.getuid():
        parser.error("private run directory is invalid")
    for name in ("identity_file", "known_hosts", "ssh_identity", "callback_port_file", "proof_file"):
        value = pathlib.Path(getattr(args, name))
        if not value.is_absolute() or value.parent != run_dir:
            parser.error("auth state path is outside the private run directory")
    control_socket = pathlib.Path(args.control_socket)
    runtime_socket_dir = control_socket.parent
    try:
        runtime_info = os.lstat(runtime_socket_dir)
        runtime_resolved = runtime_socket_dir.resolve(strict=True)
    except (OSError, RuntimeError):
        parser.error("private SSH control socket directory is missing or unsafe")
    if (not control_socket.is_absolute()
            or len(os.fsencode(control_socket)) >= CONTROL_SOCKET_LIMIT
            or control_socket.name != "auth-control.sock"
            or runtime_socket_dir.name != f"lmv3-{run_dir.name}"
            or runtime_resolved != runtime_socket_dir
            or not stat.S_ISDIR(runtime_info.st_mode)
            or runtime_info.st_uid != os.getuid()
            or stat.S_IMODE(runtime_info.st_mode) != 0o700):
        parser.error("private SSH control socket path is invalid")
    return args


def main(argv=None):
    try:
        args = _arguments(sys.argv[1:] if argv is None else argv)
        return BrowserAuthSession(args).run()
    except SystemExit:
        raise
    except Exception:
        print("browser authentication failed safely", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
