#!/usr/bin/env python3
"""Shared validation and provisioning primitives for named VM profiles."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pathlib
import stat
import struct
import subprocess
import importlib.util


IMAGE_URL = "https://cloud-images.ubuntu.com/releases/resolute/release-20261129/ubuntu-26.04-server-cloudimg-amd64.img"
IMAGE_SHA256 = "28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d"
PROFILE_OVERLAY_NAME = "disk.qcow2"
PROFILE_OVERLAY_SIZE = 64 * 1024**3
PROFILE_BASE_VIRTUAL_SIZE = 3_758_096_384
PROFILE_QCOW_MAGIC = 0x514649FB
PROFILE_QCOW_BACKING_FORMAT = 0xE2792ACA
PROFILE_QCOW_FEATURE_TABLE = 0x6803F857
PROFILE_QCOW_CLUSTER_SIZE = 65536
PROFILE_QCOW_HEADER_LENGTH = 112
PROFILE_QCOW_FEATURES = (
    (0, 0, "dirty bit"),
    (0, 1, "corrupt bit"),
    (0, 2, "external data file"),
    (0, 3, "compression type"),
    (0, 4, "extended L2 entries"),
    (1, 0, "lazy refcounts"),
    (2, 0, "bitmaps"),
    (2, 1, "raw external data"),
)


class Refused(RuntimeError):
    pass


def _validate_host_tool(path: str) -> None:
    policy_path = pathlib.Path(__file__).with_name("executable-policy.py")
    spec = importlib.util.spec_from_file_location("parent_executable_policy", policy_path)
    if spec is None or spec.loader is None:
        raise Refused("protected host executable policy is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.validate_executable(path)
    except (OSError, ValueError) as error:
        raise Refused("VM provisioning tool is not from a protected host path") from error


def validate_qcow2_info(data: object, expected_size: int | None = None) -> int:
    """Require explicit qcow2 format, expected virtual size and no file chain."""
    format_specific = data.get("format-specific") if isinstance(data, dict) else None
    format_data = format_specific.get("data") if isinstance(format_specific, dict) else None
    if not isinstance(format_data, dict):
        format_data = {}
    if (not isinstance(data, dict) or data.get("format") != "qcow2"
            or type(data.get("virtual-size")) is not int or data["virtual-size"] <= 0
            or (expected_size is not None and data["virtual-size"] != expected_size)
            or data.get("backing-filename") not in (None, "")
            or data.get("data-file") not in (None, "")
            or data.get("data-file-raw") not in (None, False)
            or format_data.get("data-file") not in (None, "")
            or format_data.get("data-file-raw") not in (None, False)):
        raise Refused("qcow2 image has an unexpected format, capacity, backing file, or external data file")
    return data["virtual-size"]


def validate_profile_overlay_info(data: object, *, expected_base: str) -> int:
    """Validate the one approved profile overlay-to-base qcow2 relationship.

    This deliberately does not relax ``validate_qcow2_info``: only named-profile
    overlays accept a backing chain; flattened images remain separately checked.
    """
    format_specific = data.get("format-specific") if isinstance(data, dict) else None
    format_data = format_specific.get("data") if isinstance(format_specific, dict) else None
    if not isinstance(format_data, dict):
        format_data = {}
    if (not isinstance(expected_base, str) or not expected_base.startswith("/")
            or os.path.realpath(expected_base) != expected_base
            or not isinstance(data, dict) or data.get("format") != "qcow2"
            or type(data.get("virtual-size")) is not int
            or data["virtual-size"] != PROFILE_OVERLAY_SIZE
            or data.get("cluster-size") != 65536
            or data.get("backing-filename") != expected_base
            or data.get("full-backing-filename") != expected_base
            or data.get("backing-filename-format") != "qcow2"
            or not isinstance(format_specific, dict)
            or format_specific.get("type") != "qcow2"
            or data.get("data-file") not in (None, "")
            or data.get("data-file-raw") not in (None, False)
            or format_data.get("data-file") not in (None, "")
            or format_data.get("data-file-raw") not in (None, False)
            or format_data.get("compat") != "1.1"
            or format_data.get("compression-type") != "zlib"
            or format_data.get("refcount-bits") not in (None, 16)
            or format_data.get("lazy-refcounts") is not False
            or format_data.get("corrupt") is not False
            or format_data.get("extended-l2") is not False):
        raise Refused("profile overlay has unexpected qcow2 geometry, backing, or features")
    return PROFILE_OVERLAY_SIZE


def validate_profile_base_info(data: object) -> int:
    """Require the exact qcow2 features observed for the pinned Resolute base."""
    format_specific = data.get("format-specific") if isinstance(data, dict) else None
    format_data = format_specific.get("data") if isinstance(format_specific, dict) else None
    if not isinstance(format_data, dict):
        format_data = {}
    if (not isinstance(data, dict) or data.get("format") != "qcow2"
            or type(data.get("virtual-size")) is not int
            or data["virtual-size"] != PROFILE_BASE_VIRTUAL_SIZE
            or data.get("cluster-size") != PROFILE_QCOW_CLUSTER_SIZE
            or data.get("backing-filename") not in (None, "")
            or data.get("full-backing-filename") not in (None, "")
            or data.get("backing-filename-format") not in (None, "")
            or data.get("data-file") not in (None, "")
            or data.get("data-file-raw") not in (None, False)
            or not isinstance(format_specific, dict)
            or format_specific.get("type") != "qcow2"
            or format_data.get("compat") != "1.1"
            or format_data.get("compression-type") != "zlib"
            or format_data.get("refcount-bits") != 16
            or format_data.get("lazy-refcounts") is not False
            or format_data.get("corrupt") is not False
            or format_data.get("extended-l2") is not False
            or format_data.get("data-file") not in (None, "")
            or format_data.get("data-file-raw") not in (None, False)):
        raise Refused("approved profile base has unexpected qcow2 geometry or features")
    return PROFILE_BASE_VIRTUAL_SIZE


def verify_approved_profile_base_fd(fd: int, *, expected_identity: tuple[int, int] | None = None,
                                    expected_path: str,
                                    qemu_img: str = "/usr/bin/qemu-img") -> dict[str, int | str]:
    """Reverify the pinned immutable base by its already-open read-only FD."""
    if type(fd) is not int or fd < 0:
        raise Refused("approved profile base descriptor is invalid")
    if (not isinstance(qemu_img, str) or not qemu_img.startswith("/")
            or os.path.realpath(qemu_img) != qemu_img):
        raise Refused("qemu-img must be an absolute canonical host executable")
    if (not isinstance(expected_path, str) or not expected_path.startswith("/")
            or os.path.realpath(expected_path) != expected_path):
        raise Refused("approved profile base path is not canonical")
    _validate_host_tool(qemu_img)
    try:
        info = os.fstat(fd)
        access_mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        opened_path = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as error:
        raise Refused("approved profile base descriptor is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1
            or access_mode != os.O_RDONLY
            or opened_path != expected_path
            or (expected_identity is not None
                and (info.st_dev, info.st_ino) != expected_identity)
            or _sha256_fd(fd) != IMAGE_SHA256):
        raise Refused("approved profile base identity, mode, access, or digest is invalid")
    result = subprocess.run(
        [qemu_img, "info", "--output=json", "-f", "qcow2", f"/proc/self/fd/{fd}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=False, timeout=30, close_fds=True, pass_fds=(fd,))
    if result.returncode != 0:
        raise Refused("qemu-img could not verify the approved profile base descriptor")
    try:
        parsed = json.loads(result.stdout)
        validate_profile_base_info(parsed)
    except (UnicodeError, json.JSONDecodeError, TypeError) as error:
        raise Refused("qemu-img returned malformed approved-base metadata") from error
    return {"device": info.st_dev, "inode": info.st_ino,
            "virtual_size": PROFILE_BASE_VIRTUAL_SIZE, "sha256": IMAGE_SHA256}


def _pread_exact(fd: int, size: int, offset: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        block = os.pread(fd, size - len(chunks), offset + len(chunks))
        if not block:
            raise Refused("profile overlay header is truncated")
        chunks.extend(block)
    return bytes(chunks)


def _profile_feature_table() -> bytes:
    table = bytearray()
    for feature_type, bit, name in PROFILE_QCOW_FEATURES:
        encoded = name.encode("ascii")
        if len(encoded) > 46:
            raise AssertionError("fixed qcow2 feature label exceeds its field")
        table.extend(bytes((feature_type, bit)))
        table.extend(encoded)
        table.extend(b"\0" * (46 - len(encoded)))
    return bytes(table)


def inspect_profile_overlay_fd(fd: int, *, expected_base: str,
                               expected_identity: tuple[int, int] | None = None,
                               expected_uid: int | None = None) -> dict[str, int | str]:
    """Inspect the approved qcow2 v3 overlay using only an already-open FD.

    No tool is launched and no path in the image header is opened or resolved.
    Read-only callers may supply O_RDONLY; QEMU callers retain their O_RDWR
    descriptor. Callers must acquire the profile operation/start serialization
    before opening the leaf and retain the descriptor through QEMU exec.
    """
    if type(fd) is not int or fd < 0:
        raise Refused("profile overlay descriptor is invalid")
    if (not isinstance(expected_base, str) or not expected_base.startswith("/")
            or os.path.realpath(expected_base) != expected_base
            or any(character in expected_base for character in ("\0", "\n", "\r"))):
        raise Refused("approved profile base path is not canonical")
    backing_bytes = expected_base.encode("utf-8", errors="strict")
    if not backing_bytes or len(backing_bytes) > 4096:
        raise Refused("approved profile base path exceeds its fixed bound")
    try:
        info = os.fstat(fd)
        descriptor_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        access_mode = descriptor_flags & os.O_ACCMODE
    except OSError as error:
        raise Refused("profile overlay descriptor is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or access_mode not in (os.O_RDONLY, os.O_RDWR)
            or descriptor_flags & getattr(os, "O_PATH", 0)
            or (expected_uid is not None and info.st_uid != expected_uid)
            or (expected_identity is not None
                and (info.st_dev, info.st_ino) != expected_identity)
            or info.st_size < PROFILE_QCOW_CLUSTER_SIZE):
        raise Refused("profile overlay descriptor identity, owner, mode, or sparse allocation is invalid")

    header = _pread_exact(fd, PROFILE_QCOW_HEADER_LENGTH, 0)
    fields = struct.unpack(">IIQI I Q I I Q Q I I Q Q Q Q I I", header[:104])
    (magic, version, backing_offset, backing_length, cluster_bits, virtual_size,
     crypt_method, l1_size, l1_offset, refcount_table_offset,
     refcount_table_clusters, snapshots, snapshots_offset, incompatible,
     compatible, autoclear, refcount_order, header_length) = fields
    cluster_size = 1 << cluster_bits if cluster_bits < 32 else 0
    if (any(header[104:PROFILE_QCOW_HEADER_LENGTH])
            or magic != PROFILE_QCOW_MAGIC or version != 3
            or cluster_size != PROFILE_QCOW_CLUSTER_SIZE
            or virtual_size != PROFILE_OVERLAY_SIZE or crypt_method != 0
            or snapshots != 0 or snapshots_offset != 0
            or incompatible != 0 or compatible != 0 or autoclear != 0
            or refcount_order != 4 or header_length != PROFILE_QCOW_HEADER_LENGTH
            or l1_size <= 0 or l1_size > 1_048_576
            or l1_offset < cluster_size or l1_offset % cluster_size != 0
            or refcount_table_offset < cluster_size
            or refcount_table_offset % cluster_size != 0
            or refcount_table_clusters < 1 or refcount_table_clusters > 1024
            or l1_offset + l1_size * 8 > info.st_size
            or refcount_table_offset + refcount_table_clusters * cluster_size > info.st_size
            or not (l1_offset + l1_size * 8 <= refcount_table_offset
                    or l1_offset >= refcount_table_offset + refcount_table_clusters * cluster_size)
            or backing_length != len(backing_bytes)):
        raise Refused("profile overlay qcow2 header has unsupported geometry or features")

    expected_feature_table = _profile_feature_table()
    position = header_length
    saw_format = False
    saw_feature_table = False
    terminated = False
    while position + 8 <= backing_offset:
        extension_header = _pread_exact(fd, 8, position)
        extension_magic, extension_length = struct.unpack(">II", extension_header)
        position += 8
        if extension_magic == 0:
            if extension_length != 0:
                raise Refused("profile overlay has a malformed qcow2 extension terminator")
            terminated = True
            break
        if extension_length > PROFILE_QCOW_CLUSTER_SIZE or position + extension_length > backing_offset:
            raise Refused("profile overlay qcow2 extension exceeds its fixed bounds")
        payload = _pread_exact(fd, extension_length, position)
        padded_length = (extension_length + 7) & ~7
        padding = _pread_exact(fd, padded_length - extension_length, position + extension_length)
        if any(padding):
            raise Refused("profile overlay qcow2 extension has nonzero padding")
        position += padded_length
        if extension_magic == PROFILE_QCOW_BACKING_FORMAT:
            if saw_format or payload != b"qcow2":
                raise Refused("profile overlay backing-format extension is invalid")
            saw_format = True
        elif extension_magic == PROFILE_QCOW_FEATURE_TABLE:
            if saw_feature_table or payload != expected_feature_table:
                raise Refused("profile overlay feature table is unknown or unsupported")
            saw_feature_table = True
        else:
            # This rejects external-data-file extensions and every future or
            # vendor-specific extension without dereferencing its payload.
            raise Refused("profile overlay contains an unsupported qcow2 extension")
    if (not terminated or position != backing_offset or not saw_format or not saw_feature_table
            or backing_offset + backing_length > info.st_size):
        raise Refused("profile overlay qcow2 extension/backing layout is unsupported")
    recorded_base = _pread_exact(fd, backing_length, backing_offset)
    if recorded_base != backing_bytes:
        raise Refused("profile overlay backing reference does not match the approved base")

    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "virtual_size": virtual_size,
        "allocated_bytes": info.st_blocks * 512,
        "backing_file": expected_base,
    }


def _sha256_fd(fd: int) -> str:
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while block := os.read(fd, 1024 * 1024):
        digest.update(block)
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest()


def create_profile_overlay(*, base_path: str, base_sha256: str,
                           base_virtual_size: int, directory_fd: int,
                           directory_uid: int, directory_gid: int,
                           qemu_img: str = "/usr/bin/qemu-img") -> dict[str, int | str]:
    """Create one exclusive, sparse profile overlay under an already-open VM dir.

    The caller must derive ``base_path`` from the protected profile/base
    descriptor and hold the profile mutation lock. The directory descriptor
    must refer to that profile's protected ``vm`` directory. This primitive
    independently verifies the immutable input bytes, exact qemu-img backing
    metadata, output inode, sparse allocation and qcow2 consistency. Failed
    creations are retained for inspection; no path-based cleanup is attempted.
    """
    if (not isinstance(base_path, str) or not base_path.startswith("/")
            or os.path.realpath(base_path) != base_path):
        raise Refused("approved profile base path must be absolute and canonical")
    if (not isinstance(base_sha256, str)
            or len(base_sha256) != 64
            or any(character not in "0123456789abcdef" for character in base_sha256)):
        raise Refused("approved profile base digest is malformed")
    if base_sha256 != IMAGE_SHA256 or type(base_virtual_size) is not int \
            or base_virtual_size != PROFILE_BASE_VIRTUAL_SIZE:
        raise Refused("profile overlay source does not match the exact approved base")
    if (not isinstance(qemu_img, str) or not qemu_img.startswith("/")
            or os.path.realpath(qemu_img) != qemu_img):
        raise Refused("qemu-img must be an absolute canonical host executable")
    _validate_host_tool(qemu_img)

    try:
        base_fd = os.open(base_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("approved profile base image could not be opened safely") from error
    try:
        base_info = os.fstat(base_fd)
        path_info = os.stat(base_path, follow_symlinks=False)
        if (not stat.S_ISREG(base_info.st_mode) or base_info.st_nlink != 1
                or base_info.st_mode & 0o222
                or (base_info.st_dev, base_info.st_ino) != (path_info.st_dev, path_info.st_ino)
                or _sha256_fd(base_fd) != base_sha256):
            raise Refused("approved profile base image identity, mode, or digest is invalid")
    finally:
        os.close(base_fd)

    try:
        directory_info = os.fstat(directory_fd)
        if (not stat.S_ISDIR(directory_info.st_mode)
                or type(directory_uid) is not int or directory_info.st_uid != directory_uid
                or type(directory_gid) is not int or directory_info.st_gid != directory_gid
                or stat.S_IMODE(directory_info.st_mode) != 0o700):
            raise Refused("profile VM directory descriptor has unsafe owner, group, mode, or type")
        try:
            os.stat(PROFILE_OVERLAY_NAME, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused("preserving pre-existing profile disk evidence")
    except OSError as error:
        raise Refused("profile VM directory is unavailable") from error

    overlay_path = f"/proc/self/fd/{directory_fd}/{PROFILE_OVERLAY_NAME}"
    base_result = subprocess.run(
        [qemu_img, "info", "--output=json", "-f", "qcow2", base_path],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=False, timeout=30, close_fds=True)
    if base_result.returncode != 0:
        raise Refused("qemu-img could not verify the approved profile base")
    try:
        base_json = json.loads(base_result.stdout)
        if validate_qcow2_info(base_json, base_virtual_size) != base_virtual_size:
            raise Refused("approved profile base geometry does not match its record")
    except (UnicodeError, json.JSONDecodeError, TypeError) as error:
        raise Refused("qemu-img returned malformed approved-base metadata") from error

    old_umask = os.umask(0o077)
    try:
        create = subprocess.run(
            [qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
             base_path, overlay_path, "64G"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False, timeout=60, close_fds=True, pass_fds=(directory_fd,))
    finally:
        os.umask(old_umask)
    if create.returncode != 0:
        raise Refused("sparse profile overlay creation failed; evidence retained")
    try:
        os.chown(PROFILE_OVERLAY_NAME, directory_uid, directory_gid,
                 dir_fd=directory_fd, follow_symlinks=False)
    except OSError as error:
        raise Refused("created profile overlay ownership could not be committed") from error

    try:
        overlay_fd = os.open(PROFILE_OVERLAY_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=directory_fd)
    except OSError as error:
        raise Refused("created profile overlay could not be opened by its directory identity") from error
    try:
        overlay_info = os.fstat(overlay_fd)
        path_info = os.stat(PROFILE_OVERLAY_NAME, dir_fd=directory_fd, follow_symlinks=False)
        allocated = overlay_info.st_blocks * 512
        if (not stat.S_ISREG(overlay_info.st_mode) or overlay_info.st_nlink != 1
                or overlay_info.st_uid != directory_uid or overlay_info.st_gid != directory_gid
                or stat.S_IMODE(overlay_info.st_mode) != 0o600
                or (overlay_info.st_dev, overlay_info.st_ino) != (path_info.st_dev, path_info.st_ino)
                or allocated >= PROFILE_OVERLAY_SIZE):
            raise Refused("created profile overlay has unsafe identity, mode, or allocation")

        info_result = subprocess.run(
            [qemu_img, "info", "--output=json", "-f", "qcow2", overlay_path],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=False, timeout=30, close_fds=True, pass_fds=(directory_fd,))
        if info_result.returncode != 0:
            raise Refused("qemu-img could not verify the created profile overlay")
        try:
            image_info = json.loads(info_result.stdout)
            validate_profile_overlay_info(image_info, expected_base=base_path)
        except (UnicodeError, json.JSONDecodeError, TypeError) as error:
            raise Refused("qemu-img returned malformed profile overlay metadata") from error

        check = subprocess.run(
            [qemu_img, "check", "-f", "qcow2", overlay_path],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False, timeout=60, close_fds=True, pass_fds=(directory_fd,))
        if check.returncode != 0:
            raise Refused("created profile overlay failed qemu-img consistency check")
        os.fsync(overlay_fd)
    finally:
        os.close(overlay_fd)
    os.fsync(directory_fd)

    return {
        "device": overlay_info.st_dev,
        "inode": overlay_info.st_ino,
        "virtual_size": PROFILE_OVERLAY_SIZE,
        "allocated_bytes": allocated,
        "backing_file": base_path,
    }


def _info(qemu_img: str, path: str, *, directory_fd: int, file_fd: int | None = None) -> dict:
    pass_fds = (directory_fd,) if file_fd is None else (directory_fd, file_fd)
    result = subprocess.run([qemu_img, "info", "--output=json", "-f", "qcow2", path],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=False, timeout=30, close_fds=True,
                            pass_fds=pass_fds)
    if result.returncode != 0:
        raise Refused("qemu-img could not inspect the explicitly qcow2 image")
    try:
        value = json.loads(result.stdout)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("qemu-img returned malformed image metadata") from error
    if not isinstance(value, dict):
        raise Refused("qemu-img returned invalid image metadata")
    return value


if __name__ == "__main__":
    raise SystemExit("parent-provision.py is a shared profile provisioning primitive, not an installer")
