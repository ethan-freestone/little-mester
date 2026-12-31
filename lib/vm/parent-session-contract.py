#!/usr/bin/env python3
"""Canonical protected guest launchers for persistent OpenCode sessions."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import pathlib
import stat


GUEST_HELPER = pathlib.Path(__file__).with_name("guest-user-dirs.py").read_bytes()
CLOUD_INIT_STATUS_HELPER = pathlib.Path(__file__).with_name("cloud-init-status.py").read_bytes()
PARENT_GUEST_PROBES_HELPER = pathlib.Path(__file__).with_name("parent-guest-probes.py").read_bytes()
OPENCODE_CLI_CONFIG_HELPER = pathlib.Path(__file__).with_name("opencode-cli-config.py").read_bytes()
MCP_PROFILE_SETTINGS_HELPER = pathlib.Path(__file__).with_name(
    "mcp-profile-settings.py").read_bytes()
MCP_SERVER_BUNDLE = pathlib.Path(__file__).with_name("little-mester-mcp.cjs").read_bytes()

TUI_LAUNCHER_TEMPLATE = b"""#!/bin/sh
set -eu
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != '--continue' ]; }; then
  printf '%s\\n' 'REFUSED: unsupported protected OpenCode session mode' >&2
  exit 64
fi
/usr/bin/python3 -I /usr/local/libexec/lm-guest-user-dirs.py prepare-auth
umask 077
cd @WORKSPACE@
exec /usr/bin/env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin TERM=${TERM:-xterm-256color} LANG=C.UTF-8 XDG_DATA_HOME=/home/mester/.local/share XDG_CONFIG_HOME=/home/mester/.config /usr/local/libexec/lm-opencode "$@"
"""
MCP_LAUNCHER = b"""#!/bin/sh
set -eu
if [ "$#" -ne 0 ]; then
  printf '%s\\n' 'REFUSED: unsupported protected MCP server arguments' >&2
  exit 64
fi
ticket_dir=$(/usr/bin/python3 -I /usr/local/libexec/mcp-profile-settings.py --ticket-store) || exit 78
cd /usr/local/libexec
exec /usr/bin/env -i HOME=/home/mester PATH=/usr/bin:/bin LANG=C.UTF-8 TICKET_DIR="$ticket_dir" /usr/bin/node /usr/local/libexec/little-mester-mcp.cjs
"""
DEFAULT_WORKSPACE = "/home/mester/workspace"
SYSTEM_WORKSPACE = "/workspace"

_VERSION_PATH = pathlib.Path(__file__).with_name("opencode-version.py")
_VERSION_SPEC = importlib.util.spec_from_file_location(
    "parent_contract_opencode_version", _VERSION_PATH)
if _VERSION_SPEC is None or _VERSION_SPEC.loader is None:
    raise RuntimeError("supported OpenCode version policy is unavailable")
_VERSION_POLICY = importlib.util.module_from_spec(_VERSION_SPEC)
_VERSION_SPEC.loader.exec_module(_VERSION_POLICY)
SUPPORTED_OPENCODE_VERSION = _VERSION_POLICY.SUPPORTED_VERSION
EXPECTED_OPENCODE_EXECUTABLE_OUTPUT = _VERSION_POLICY.EXPECTED_EXECUTABLE_OUTPUT
OPENCODE_PACKAGE_SPEC = _VERSION_POLICY.PACKAGE_SPEC


def assets_for_workspace(workspace_path: str = DEFAULT_WORKSPACE) -> dict:
    if workspace_path not in (DEFAULT_WORKSPACE, SYSTEM_WORKSPACE):
        raise ValueError("protected session workspace path is not one of the fixed guest locations")
    launcher = TUI_LAUNCHER_TEMPLATE.replace(b"@WORKSPACE@", workspace_path.encode("ascii"))
    return {**ASSETS, "/usr/local/bin/lm-opencode": (launcher, "0755")}


TUI_LAUNCHER = TUI_LAUNCHER_TEMPLATE.replace(b"@WORKSPACE@", DEFAULT_WORKSPACE.encode("ascii"))

PROFILE_CLI_CONFIG_SCRIPT = (
    "export XDG_CONFIG_HOME=/home/mester/.config\n"
    "if [ -r /etc/opencode/plugins/little-mester-host-metrics-tui/package.json ]; then\n"
    "  OPENCODE_CLI_CONFIG_CONTENT=$(/usr/bin/python3 -I /usr/local/libexec/lm-opencode-cli-config.py --host-metrics) || exit 78\n"
    "else\n"
    "  OPENCODE_CLI_CONFIG_CONTENT=$(/usr/bin/python3 -I /usr/local/libexec/lm-opencode-cli-config.py) || exit 78\n"
    "fi\n"
    "OPENCODE_CONFIG_CONTENT=$(/usr/bin/python3 -I /usr/local/libexec/lm-opencode-cli-config.py --server-config) || exit 78\n"
    "export OPENCODE_CLI_CONFIG_CONTENT OPENCODE_CONFIG_CONTENT\n"
)

OPENCODE_RUNNER = b"""#!/bin/sh
set -eu
export XDG_CONFIG_HOME=/home/mester/.config
OPENCODE_CONFIG=/etc/opencode/opencode.json
if [ -r /etc/opencode/plugins/little-mester-host-metrics-tui/package.json ]; then
  OPENCODE_CLI_CONFIG_CONTENT=$(/usr/bin/python3 -I /usr/local/libexec/lm-opencode-cli-config.py --host-metrics)
else
  OPENCODE_CLI_CONFIG_CONTENT=$(/usr/bin/python3 -I /usr/local/libexec/lm-opencode-cli-config.py)
fi
OPENCODE_CONFIG_CONTENT=$(/usr/bin/python3 -I /usr/local/libexec/lm-opencode-cli-config.py --server-config)
export OPENCODE_CONFIG OPENCODE_CLI_CONFIG_CONTENT OPENCODE_CONFIG_CONTENT
export METRICS_MODE=vm
export HTTP_PROXY=http://10.0.2.100:3128 HTTPS_PROXY=http://10.0.2.100:3128
export http_proxy=http://10.0.2.100:3128 https_proxy=http://10.0.2.100:3128
export NO_PROXY=localhost,127.0.0.1,10.0.2.100 no_proxy=localhost,127.0.0.1,10.0.2.100
export OPENCODE_DISABLE_PROJECT_CONFIG=1
export OPENCODE_DISABLE_AUTOUPDATE=1 OPENCODE_DISABLE_SHARE=1 OPENCODE_DISABLE_TELEMETRY=1
export DO_NOT_TRACK=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 OTEL_SDK_DISABLED=true
export OTEL_TRACES_EXPORTER=none OTEL_LOGS_EXPORTER=none OTEL_METRICS_EXPORTER=none
export SENTRY_DSN= OTEL_EXPORTER_OTLP_ENDPOINT= OTEL_EXPORTER_OTLP_HEADERS=
service_hostname=$(/usr/local/bin/opencode service get hostname) || exit 78
case "$service_hostname" in ""|127.0.0.1) ;; *) printf '%s\\n' 'REFUSED: OpenCode service hostname must remain guest-loopback' >&2; exit 78 ;; esac
service_status_is_loopback() {
  case "$1" in
    stopped) return 0 ;;
    http://127.0.0.1:*)
      service_port=${1#http://127.0.0.1:}
      case "$service_port" in ''|*[!0-9]*|??????*) return 1 ;; esac
      [ "$service_port" -ge 1 ] && [ "$service_port" -le 65535 ]
      ;;
    *) return 1 ;;
  esac
}
service_status=$(/usr/local/bin/opencode service status) || exit 78
service_status_is_loopback "$service_status" || {
  printf '%s\\n' 'REFUSED: OpenCode service is not guest-loopback' >&2
  exit 78
}
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != '--continue' ]; }; then
  printf '%s\\n' 'REFUSED: unsupported protected OpenCode session mode' >&2
  exit 64
fi
exec /usr/local/bin/opencode "$@"
"""

AUTH_LAUNCHER = b"""#!/bin/sh
set -eu
/usr/bin/python3 -I /usr/local/libexec/lm-guest-user-dirs.py prepare-auth
umask 077
exec /usr/bin/env -i HOME=/home/mester PATH=/usr/local/bin TERM=xterm-256color LANG=C.UTF-8 XDG_DATA_HOME=/home/mester/.local/share XDG_CONFIG_HOME=/home/mester/.config OPENCODE_CONFIG=/etc/opencode/opencode.json OPENCODE_DISABLE_PROJECT_CONFIG=1 OPENCODE_DISABLE_AUTOUPDATE=1 OPENCODE_DISABLE_SHARE=1 OPENCODE_DISABLE_TELEMETRY=1 DO_NOT_TRACK=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 SENTRY_DSN= OTEL_EXPORTER_OTLP_ENDPOINT= OTEL_EXPORTER_OTLP_HEADERS= HTTP_PROXY=http://10.0.2.100:3128 HTTPS_PROXY=http://10.0.2.100:3128 http_proxy=http://10.0.2.100:3128 https_proxy=http://10.0.2.100:3128 NO_PROXY=localhost,127.0.0.1,10.0.2.100 no_proxy=localhost,127.0.0.1,10.0.2.100 /usr/local/bin/opencode auth login openai --method chatgpt-browser
"""


ASSETS = {
    "/usr/local/libexec/opencode-version.py": (_VERSION_PATH.read_bytes(), "0644"),
    "/usr/local/bin/lm-opencode": (TUI_LAUNCHER, "0755"),
    "/usr/local/libexec/lm-opencode": (OPENCODE_RUNNER, "0755"),
    "/usr/local/libexec/lm-opencode-auth": (AUTH_LAUNCHER, "0755"),
    "/usr/local/libexec/lm-guest-user-dirs.py": (GUEST_HELPER, "0644"),
    "/usr/local/libexec/mester-vm-cloud-init-status.py":
        (CLOUD_INIT_STATUS_HELPER, "0644"),
    "/usr/local/libexec/lm-parent-guest-probes.py":
        (PARENT_GUEST_PROBES_HELPER, "0644"),
    "/usr/local/libexec/lm-opencode-cli-config.py":
        (OPENCODE_CLI_CONFIG_HELPER, "0644"),
    "/usr/local/libexec/mcp-profile-settings.py":
        (MCP_PROFILE_SETTINGS_HELPER, "0644"),
    "/usr/local/libexec/little-mester-mcp.cjs":
        (MCP_SERVER_BUNDLE, "0644"),
    "/usr/local/libexec/lm-mcp-server": (MCP_LAUNCHER, "0755"),
}

INSTALL_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SOURCE_PLUGIN_ROOT = INSTALL_ROOT / "agent/opencode/plugins/little-mester-exit-confirm"
PLUGIN_ROOT = (_SOURCE_PLUGIN_ROOT if _SOURCE_PLUGIN_ROOT.is_dir()
               else pathlib.Path(__file__).with_name("plugins"))
_SOURCE_METRICS_PLUGIN_ROOT = INSTALL_ROOT / "agent/opencode/plugins/host-metrics-tui"
METRICS_PLUGIN_ROOT = (_SOURCE_METRICS_PLUGIN_ROOT if _SOURCE_METRICS_PLUGIN_ROOT.is_dir()
                       else pathlib.Path(__file__).with_name("host-metrics-tui"))
_SOURCE_LOGO_PLUGIN_ROOT = INSTALL_ROOT / "agent/opencode/plugins/little-mester-logo"
LOGO_PLUGIN_ROOT = (_SOURCE_LOGO_PLUGIN_ROOT if _SOURCE_LOGO_PLUGIN_ROOT.is_dir()
                    else pathlib.Path(__file__).with_name("little-mester-logo"))
PROTECTED_PLUGIN_ASSETS = {
    f"/etc/opencode/plugins/little-mester-exit-confirm/{name}":
        (PLUGIN_ROOT / name).read_bytes()
    for name in ("package.json", "tui.tsx")
}
METRICS_PLUGIN_ASSETS = {
    f"/etc/opencode/plugins/little-mester-host-metrics-tui/{name}":
        (METRICS_PLUGIN_ROOT / name).read_bytes()
    for name in ("package.json", "tui.tsx", "metrics-endpoint.js", "metrics-endpoint.d.ts",
                 "metrics-state.js", "metrics-state.d.ts")
}
LOGO_PLUGIN_ASSETS = {
    f"/etc/opencode/plugins/little-mester-logo/{name}":
        (LOGO_PLUGIN_ROOT / name).read_bytes()
    for name in ("package.json", "tui.tsx")
}
ASSET_SHA256 = {
    path: hashlib.sha256(content).hexdigest()
    for path, (content, _) in ASSETS.items()
}
ASSET_SHA256.update({
    path: hashlib.sha256(content).hexdigest()
    for path, content in {**PROTECTED_PLUGIN_ASSETS, **LOGO_PLUGIN_ASSETS}.items()
})


def readiness_checks(*, include_opencode: bool = True,
                     workspace_path: str = DEFAULT_WORKSPACE,
                     include_metrics_plugin: bool | None = None) -> str:
    checks = ["test -x /usr/local/bin/lm-opencode || exit 43"]
    if include_opencode:
        checks.extend([
            "if [ ! -x /usr/local/bin/opencode ]; then printf '%s\\n' 'KVM_M2_READINESS_FAIL check=opencode-executable path=/usr/local/bin/opencode'; exit 44; fi",
            "opencode_version=$(/usr/local/bin/opencode --version 2>/dev/null) || { printf '%s\\n' 'KVM_M2_READINESS_FAIL check=opencode-version-command'; exit 44; }",
            f"if [ \"$opencode_version\" != '{EXPECTED_OPENCODE_EXECUTABLE_OUTPUT}' ]; then printf '%s\\n' 'KVM_M2_READINESS_FAIL check=opencode-version expected=opencode-v{SUPPORTED_OPENCODE_VERSION}'; exit 44; fi",
        ])
    workspace_assets = assets_for_workspace(workspace_path)
    digests = {path: hashlib.sha256(content).hexdigest()
               for path, (content, _mode) in workspace_assets.items()}
    digests.update({path: digest for path, digest in ASSET_SHA256.items()
                    if path != "/usr/local/bin/lm-opencode"})
    digests.update({path: hashlib.sha256(content).hexdigest()
                    for path, content in {**PROTECTED_PLUGIN_ASSETS,
                                          **LOGO_PLUGIN_ASSETS}.items()})
    if include_metrics_plugin is None:
        include_metrics_plugin = workspace_path == SYSTEM_WORKSPACE
    if type(include_metrics_plugin) is not bool:
        raise ValueError("metrics plugin selection must be a boolean")
    if include_metrics_plugin:
        digests.update({path: hashlib.sha256(content).hexdigest()
                        for path, content in METRICS_PLUGIN_ASSETS.items()})
    for path, digest in sorted(digests.items()):
        checks.append(f"printf '%s  %s\\n' '{digest}' '{path}' | sha256sum -c - >/dev/null || exit 45")
    return "; ".join(checks)


def parent_cloud_init_data(*, host_private: str, host_public: str,
                           control_public: str,
                           hostname: str = "little-mester-parent") -> dict:
    """Compatibility adapter for the legacy parent guest's unchanged base."""
    import importlib.util

    bootstrap_path = pathlib.Path(__file__).with_name("guest-bootstrap.py")
    spec = importlib.util.spec_from_file_location("parent_guest_bootstrap", bootstrap_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("shared guest bootstrap generator is unavailable")
    bootstrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bootstrap)
    data = bootstrap.build_legacy_parent_base(
        name=hostname, uid=1000, ssh_key=control_public.strip())
    return add_protected_session(data, host_private=host_private,
                                 host_public=host_public, control_public=control_public)


def add_protected_session(data: dict, *, host_private: str, host_public: str,
                          control_public: str,
                          workspace_path: str = DEFAULT_WORKSPACE,
                          include_metrics_plugin: bool | None = None) -> dict:
    """Layer protected SSH, OpenCode, proxy and session assets over a guest base."""
    for value in (host_private, host_public, control_public):
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            raise ValueError("invalid fixed guest SSH key material")
    if not isinstance(data, dict) or not isinstance(data.get("write_files"), list):
        raise ValueError("guest bootstrap base has an invalid write_files collection")
    data["ssh_pwauth"] = False
    data["disable_root"] = True
    data["ssh_deletekeys"] = False
    data["ssh_keys"] = {"ed25519_private": host_private,
                        "ed25519_public": host_public.strip()}
    plugin_files = []
    plugin_destinations = [
        ("package.json", "/etc/opencode/plugins/little-mester-exit-confirm/package.json"),
        ("tui.tsx", "/etc/opencode/plugins/little-mester-exit-confirm/tui.tsx"),
        ("package.json", "/etc/opencode/plugins/little-mester-logo/package.json"),
        ("tui.tsx", "/etc/opencode/plugins/little-mester-logo/tui.tsx"),
    ]
    if include_metrics_plugin is None:
        include_metrics_plugin = workspace_path == SYSTEM_WORKSPACE
    if type(include_metrics_plugin) is not bool:
        raise ValueError("metrics plugin selection must be a boolean")
    if include_metrics_plugin:
        plugin_destinations.extend((
            ("package.json", "/etc/opencode/plugins/little-mester-host-metrics-tui/package.json"),
            ("tui.tsx", "/etc/opencode/plugins/little-mester-host-metrics-tui/tui.tsx"),
            ("metrics-endpoint.js", "/etc/opencode/plugins/little-mester-host-metrics-tui/metrics-endpoint.js"),
            ("metrics-endpoint.d.ts", "/etc/opencode/plugins/little-mester-host-metrics-tui/metrics-endpoint.d.ts"),
            ("metrics-state.js", "/etc/opencode/plugins/little-mester-host-metrics-tui/metrics-state.js"),
            ("metrics-state.d.ts", "/etc/opencode/plugins/little-mester-host-metrics-tui/metrics-state.d.ts"),
        ))
    for name, destination in plugin_destinations:
        source_root = (METRICS_PLUGIN_ROOT if "host-metrics-tui" in destination
                       else LOGO_PLUGIN_ROOT if "little-mester-logo" in destination
                       else PLUGIN_ROOT)
        source = source_root / name
        payload = source.read_bytes()
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise ValueError(f"protected OpenCode plugin asset is unsafe: {name}")
        plugin_files.append({"path": destination, "owner": "root:root", "permissions": "0644",
                             "encoding": "b64",
                             "content": base64.b64encode(payload).decode("ascii")})
    protected_config = json.dumps(
        {"autoupdate": False, "share": "disabled", "permission": {"edit": "ask", "bash": "ask"}},
        separators=(",", ":"))
    protected_files = [
            {"path": "/etc/ssh/sshd_config.d/99-little-mester-parent.conf", "owner": "root:root",
             "permissions": "0644", "content": "HostKeyAlgorithms ssh-ed25519\n"},
            {"path": "/etc/profile.d/little-mester-parent.sh", "owner": "root:root",
             "permissions": "0644", "content": "export HTTP_PROXY=http://10.0.2.100:3128\n"
             "export HTTPS_PROXY=http://10.0.2.100:3128\nexport http_proxy=http://10.0.2.100:3128\n"
             "export https_proxy=http://10.0.2.100:3128\n"},
            {"path": "/etc/apt/apt.conf.d/90little-mester-parent-proxy", "owner": "root:root",
             "permissions": "0644", "content": 'Acquire::http::Proxy "http://10.0.2.100:3128";\n'
             'Acquire::https::Proxy "http://10.0.2.100:3128";\n'},
              {"path": "/etc/opencode/opencode.json", "owner": "root:root", "permissions": "0644",
               "content": protected_config},
              {"path": "/etc/profile.d/little-mester-opencode.sh", "owner": "root:root",
               "permissions": "0644", "content": (
                   "export OPENCODE_CONFIG=/etc/opencode/opencode.json\n"
                   + PROFILE_CLI_CONFIG_SCRIPT
                   + "export OPENCODE_DISABLE_PROJECT_CONFIG=1\n")},
             *[{"path": path, "owner": "root:root", "permissions": mode,
                "content": content.decode("utf-8")} for path, (content, mode)
               in assets_for_workspace(workspace_path).items()],
             *plugin_files,
    ]
    existing_paths = {item.get("path") for item in data["write_files"] if isinstance(item, dict)}
    data["write_files"].extend(item for item in protected_files if item["path"] not in existing_paths)
    return data
