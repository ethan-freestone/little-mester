#!/usr/bin/env python3
"""Validate that an executable and its full symlink path stay protected."""

import os
import pathlib
import stat
import sys


class UntrustedExecutablePath(ValueError):
    pass


class UntrustedHostInstallation(ValueError):
    pass


HOST_INSTALLATION_DEPENDENCIES = (
    "lib/vm/host-launcher.sh",
    "lib/vm/desktop-session-env.sh",
    "lib/vm/cloud-init.sh",
    "lib/vm/proxy.py",
    "lib/vm/bounded-log.py",
    "lib/vm/executable-policy.py",
    "lib/vm/browser-auth-session.py",
    "lib/vm/callback-listener.py",
    "lib/vm/virtiofs-socket.py",
    "lib/vm/guest-user-dirs.py",
    "lib/vm/parent-session-contract.py",
    "lib/vm/opencode-cli-config.py",
    "lib/vm/opencode-version.py",
    "lib/vm/mcp-profile-settings.py",
    "lib/vm/little-mester-mcp.cjs",
    "agent/opencode/plugins/little-mester-logo/package.json",
    "agent/opencode/plugins/little-mester-logo/tui.tsx",
    "lib/vm/parent-guest-probes.py",
    "lib/vm/guest-compatibility.py",
    "lib/vm/code-update-transaction.py",
    "lib/vm/parent-state.py",
    "lib/vm/parent-launcher.py",
    "lib/vm/parent-gate.py",
    "lib/vm/parent-supervisor.py",
    "lib/vm/parent-qemu.py",
    "lib/vm/parent-provision.py",
    "lib/vm/system-vm.py",
    "lib/vm/cloud-init-status.py",
    "lib/vm/vm-code-lock.py",
    "lib/vm/vm-stage-reporting.py",
    "lib/vm/vm-instance.py",
    "lib/vm/profile-control-core.py",
    "lib/vm/profile-control.py",
    "lib/vm/profile-virtiofs-root.json",
    "sudoers/little-mester-vm-profile-control",
    "lib/vm/runtime-root.py",
    "lib/vm/system-vm-workspace.py",
    "lib/vm/system-vm-metrics.py",
    "lib/vm/parent-metrics.py",
    "lib/vm/parent-metrics-collect.py",
    "lib/vm/system-acceptance.py",
    "lib/vm/tui-acceptance.py",
    "lib/vm/host-dependencies.py",
    "lib/vm/guest-bootstrap.py",
    "lib/vm/host-metrics-contract.py",
    "scripts/parent-readonly-safety-gate.py",
    "tools/vm-owner-acceptance",
    "tools/vm-system-install",
    "systemd/little-mester-vm.service.d/90-code-update-guard.conf",
    "systemd/little-mester-vm-proxy.service.d/90-code-update-guard.conf",
    "systemd/little-mester-vm-workspace.service.d/90-code-update-guard.conf",
    "systemd/little-mester-vm-metrics.service.d/90-code-update-guard.conf",
    "systemd/little-mester-vm.service.d/95-profile-exclusion.conf",
    "systemd/little-mester-vm-proxy.service.d/95-profile-exclusion.conf",
    "systemd/little-mester-vm-workspace.service.d/95-profile-exclusion.conf",
    "systemd/little-mester-vm-metrics.service.d/95-profile-exclusion.conf",
    "systemd-tmpfiles/little-mester-vm-control.conf",
    "systemd/little-mester-vm.service",
    "systemd/little-mester-vm-proxy.service",
    "systemd/little-mester-vm-workspace.service",
    "systemd/little-mester-vm-metrics.service",
    "sudoers/little-mester-vm",
    "agent/opencode/plugins/little-mester-exit-confirm/package.json",
    "agent/opencode/plugins/little-mester-exit-confirm/tui.tsx",
    "agent/opencode/plugins/host-metrics-tui/package.json",
    "agent/opencode/plugins/host-metrics-tui/tui.tsx",
    "agent/opencode/plugins/host-metrics-tui/metrics-endpoint.js",
    "agent/opencode/plugins/host-metrics-tui/metrics-endpoint.d.ts",
    "agent/opencode/plugins/host-metrics-tui/metrics-state.js",
    "agent/opencode/plugins/host-metrics-tui/metrics-state.d.ts",
)
BOOTSTRAP_EXECUTABLES = (
    "/usr/bin/env", "/usr/bin/bash", "/usr/bin/python3", "/usr/bin/timeout",
)


def validate_executable(
    raw_path,
    *,
    directory_owners=frozenset({0}),
    executable_owners=frozenset({0}),
    symlink_owners=frozenset({0}),
):
    """Walk lexical and symlink-target components without resolve() shortcuts."""
    path = pathlib.Path(raw_path)
    if not path.is_absolute():
        path = pathlib.Path.cwd() / path
    components = list(path.parts[1:])
    current = pathlib.Path("/")
    symlink_count = 0

    while components:
        component = components.pop(0)
        if component in ("", "."):
            continue
        if component == "..":
            current = current.parent
            continue

        candidate = current / component
        try:
            info = os.lstat(candidate)
        except OSError as error:
            raise UntrustedExecutablePath("executable path component is missing or unreadable") from error

        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in symlink_owners:
                raise UntrustedExecutablePath("executable symlink is not root-owned")
            symlink_count += 1
            if symlink_count > 40:
                raise UntrustedExecutablePath("executable symlink chain is too deep")
            target = pathlib.Path(os.readlink(candidate))
            if target.is_absolute():
                current = pathlib.Path("/")
                components = list(target.parts[1:]) + components
            else:
                components = list(target.parts) + components
            continue

        final_component = not components
        if final_component:
            if (info.st_uid not in executable_owners
                    or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                    or not stat.S_ISREG(info.st_mode)
                    or not os.access(candidate, os.X_OK)):
                raise UntrustedExecutablePath("executable is not a protected root-owned regular file")
            return candidate
        elif (info.st_uid not in directory_owners
                or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or not stat.S_ISDIR(info.st_mode)):
            raise UntrustedExecutablePath("executable path ancestor is not a protected directory")
        current = candidate

    raise UntrustedExecutablePath("executable path does not name a regular executable")


def validate_host_installation(raw_entry):
    """Validate lab-vm's exact protected installation and bootstrap tools."""
    raw = pathlib.Path(raw_entry)
    if not raw.is_absolute():
        raw = pathlib.Path.cwd() / raw
    if ".." in raw.parts:
        raise UntrustedHostInstallation(
            "host installation path must not contain parent traversal")
    entry = pathlib.Path(os.path.normpath(raw))
    root = entry.parent
    dependencies = (entry, *(root / relative for relative in HOST_INSTALLATION_DEPENDENCIES))

    # Inspect original lexical components before applying ownership checks;
    # symlinked installation paths are refused even when their targets are safe.
    facts = {}
    try:
        for path in dependencies:
            current = pathlib.Path(path.anchor)
            for component in path.parts[1:]:
                current = current / component
                info = os.lstat(current)
                if stat.S_ISLNK(info.st_mode):
                    raise UntrustedHostInstallation(
                        "protected host installation contains a symlinked path component")
                facts[current] = info

        for path in dependencies:
            for current in (path, *path.parents):
                info = facts.get(current)
                if info is None:
                    info = os.lstat(current)
                if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    raise UntrustedHostInstallation(
                        "host installation and every ancestor must be root-owned and not group/world writable")
                if current == path:
                    if not stat.S_ISREG(info.st_mode):
                        raise UntrustedHostInstallation(
                            "protected host installation contains a non-regular dependency")
                elif not stat.S_ISDIR(info.st_mode):
                    raise UntrustedHostInstallation(
                        "protected host installation path contains a non-directory component")
    except OSError as error:
        raise UntrustedHostInstallation(
            "incomplete protected host installation") from error

    # This entry point is documented for owner use from a protected, root-owned
    # installation, never through sudo from a mutable checkout.
    root_info = os.lstat("/")
    if (root_info.st_uid != 0
            or root_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            or not stat.S_ISDIR(root_info.st_mode)):
        raise UntrustedExecutablePath(
            "bootstrap executable and every ancestor must be root-owned and not group/world writable")
    for raw_tool in BOOTSTRAP_EXECUTABLES:
        validate_executable(raw_tool)
    return root


def main(arguments):
    try:
        if len(arguments) == 2 and arguments[0] == "validate-host-installation":
            print(validate_host_installation(arguments[1]))
            return 0
        if len(arguments) == 1:
            validate_executable(arguments[0])
            return 0
        print("usage: executable-policy.py PATH | validate-host-installation ENTRY",
              file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
