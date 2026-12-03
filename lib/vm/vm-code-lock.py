#!/usr/bin/env python3
"""Shared fixed lifecycle/code-update lease used by singleton and profiles."""

from __future__ import annotations

import fcntl
import grp
import os
import pathlib
import stat

CODE_UPDATE_LOCK = pathlib.Path("/etc/little-mester-vm/code-update.lock")
CODE_UPDATE_MARKER = pathlib.Path("/etc/little-mester-vm/code-update.in-progress")


class Refused(RuntimeError):
    """The fixed lifecycle lock or update interlock is unsafe or unavailable."""


def _validate_code_lock_fd(fd: int) -> None:
    try:
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
        info = os.fstat(fd)
        access = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
    except (KeyError, OSError) as error:
        raise Refused("fixed code-update lock descriptor is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != 0 or info.st_gid != control_gid
            or stat.S_IMODE(info.st_mode) != 0o660 or access != os.O_RDWR):
        raise Refused("fixed code-update lock identity is unsafe")


def take_code_lock(*, exclusive: bool = False) -> int:
    """Open and retain the protected lifecycle lock for a service or owner."""
    if os.geteuid() != 0 or type(exclusive) is not bool:
        raise Refused("fixed code-update lock requires a root service request")
    try:
        fd = os.open(CODE_UPDATE_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("fixed VM code-update lock is unavailable") from error
    try:
        _validate_code_lock_fd(fd)
        operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("fixed VM lifecycle is blocked by another runtime or code update") from error
        if CODE_UPDATE_MARKER.exists() or CODE_UPDATE_MARKER.is_symlink():
            raise Refused("fixed VM lifecycle is blocked by an incomplete code update")
        return fd
    except BaseException:
        os.close(fd)
        raise
