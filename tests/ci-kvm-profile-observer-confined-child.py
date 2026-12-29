#!/usr/bin/env python3
"""Static child helper for the empty-root observer capability regression."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import importlib.util
import json
import os
import pathlib
import sys

MAX_RESULT_BYTES = 4096
MAX_FD_PROBE = 256


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def nonstandard_descriptors() -> list[int]:
    present = []
    for descriptor in range(3, MAX_FD_PROBE):
        try:
            fcntl.fcntl(descriptor, fcntl.F_GETFD)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise
        else:
            present.append(descriptor)
    return present


def main() -> int:
    try:
        require(len(sys.argv) == 3, "invalid helper arguments")
        observer_path = pathlib.Path(sys.argv[1])
        empty_root = pathlib.Path(sys.argv[2])
        require(os.geteuid() == 0, "root is required for the chroot regression")
        require(empty_root.is_dir() and not any(empty_root.iterdir()),
                "chroot fixture is not empty")

        spec = importlib.util.spec_from_file_location(
            "ci_kvm_profile_observer_confined_test", observer_path)
        require(spec is not None and spec.loader is not None,
                "could not load checked-in observer before chroot")
        observer = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = observer
        spec.loader.exec_module(observer)
        require(not nonstandard_descriptors(),
                "child retained a non-stdio descriptor before chroot")

        os.chroot(empty_root)
        os.chdir("/")
        observer._drop_observer_capabilities()

        header = observer._CapabilityHeader(0x20080522, 0)
        data = (observer._CapabilityData * 2)()
        data_pointer = ctypes.cast(data, ctypes.POINTER(observer._CapabilityData))
        require(observer._LIBC.capget(ctypes.byref(header), data_pointer) == 0,
                "capget failed after observer confinement")
        effective = data[0].effective | (data[1].effective << 32)
        permitted = data[0].permitted | (data[1].permitted << 32)
        inheritable = data[0].inheritable | (data[1].inheritable << 32)

        ctypes.set_errno(0)
        no_new_privs = observer._LIBC.prctl(39, 0, 0, 0, 0)
        require(no_new_privs == 1, "NoNewPrivs is not effective after observer confinement")

        supported_bounding_caps = 0
        for capability in range(64):
            ctypes.set_errno(0)
            value = observer._LIBC.prctl(23, capability, 0, 0, 0)
            error_number = ctypes.get_errno()
            if value == -1 and error_number == errno.EINVAL:
                continue
            require(value == 0,
                    "observer bounding capability remains after confinement")
            supported_bounding_caps += 1

        require(effective == observer._OBSERVER_CAPABILITY_MASK
                and permitted == observer._OBSERVER_CAPABILITY_MASK
                and inheritable == 0 and supported_bounding_caps > 0,
                "observer capability sets differ from their fixed confined result")
        require(not nonstandard_descriptors(),
                "child retained a non-stdio descriptor after chroot and capability drop")

        response = json.dumps({
            "chroot_empty": True,
            "effective": effective,
            "permitted": permitted,
            "inheritable": inheritable,
            "bounding_supported": supported_bounding_caps,
            "no_new_privs": no_new_privs,
            "nonstdio_fds": [],
        }, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        require(len(response) <= MAX_RESULT_BYTES, "bounded result exceeded its fixed limit")
        view = memoryview(response)
        while view:
            written = os.write(1, view)
            require(written > 0, "bounded result write made no progress")
            view = view[written:]
        return 0
    except BaseException as error:  # report only a bounded fixed-child failure
        message = (f"observer-confined-child-failed:{type(error).__name__}:"
                   f"{str(error).replace(chr(10), ' ')[:160]}\n").encode("utf-8", "replace")
        try:
            os.write(2, message[:256])
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
