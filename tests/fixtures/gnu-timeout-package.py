"""Fetch and privately extract a pinned GNU coreutils timeout fixture."""

from __future__ import annotations

import hashlib
import io
import pathlib
import platform
import ssl
import stat
import tarfile
import urllib.error
import urllib.request
from typing import NamedTuple


class Package(NamedTuple):
    filename: str
    size: int
    sha256: str
    version: str


# Package sizes and SHA256 values are pinned from Debian Bullseye's signed
# main/binary-*/Packages indexes. The older package baseline keeps the GNU
# timeout executable usable on supported hosts with older glibc versions.
PACKAGES = {
    "amd64": Package(
        "coreutils_8.32-4+b1_amd64.deb",
        2_866_720,
        "3558a412ab51eee4b60641327cb145bb91415f127769823b68f9335585b308d4",
        "8.32-4+b1",
    ),
    "arm64": Package(
        "coreutils_8.32-4_arm64.deb",
        2_776_904,
        "6210c84d6ff84b867dc430f661f22f536e1704c27bdb79de38e26f75b853d9c0",
        "8.32-4",
    ),
}

ARCHITECTURES = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}
PACKAGE_BASE_URL = "https://deb.debian.org/debian/pool/main/c/coreutils/"


def _download(package: Package) -> bytes:
    url = PACKAGE_BASE_URL + package.filename
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(
                request, timeout=30, context=ssl.create_default_context()) as response:
            if response.status != 200 or response.geturl() != url:
                raise RuntimeError(
                    "GNU timeout fixture download returned an unexpected HTTPS response"
                )
            content_length = response.headers.get("Content-Length", "")
            if not content_length.isdecimal() or int(content_length) != package.size:
                raise RuntimeError(
                    "GNU timeout fixture download has an unexpected package size"
                )
            data = response.read(package.size + 1)
    except (OSError, TimeoutError, urllib.error.URLError):
        raise RuntimeError(
            "could not download the pinned GNU coreutils fixture over HTTPS"
        ) from None

    if len(data) != package.size:
        raise RuntimeError("GNU timeout fixture download is truncated or oversized")
    if hashlib.sha256(data).hexdigest() != package.sha256:
        raise RuntimeError("GNU timeout fixture package SHA256 does not match its pin")
    return data


def _ar_members(package_data: bytes) -> dict[str, bytes]:
    if not package_data.startswith(b"!<arch>\n"):
        raise RuntimeError("pinned GNU coreutils package is not a Debian archive")

    members: dict[str, bytes] = {}
    position = 8
    while position < len(package_data):
        header = package_data[position:position + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise RuntimeError("pinned GNU coreutils package has an invalid archive header")
        try:
            name = header[:16].decode("ascii").strip().removesuffix("/")
            size_text = header[48:58].decode("ascii").strip()
            if not size_text.isdecimal():
                raise ValueError
            size = int(size_text)
        except (UnicodeDecodeError, ValueError):
            raise RuntimeError("pinned GNU coreutils package has an invalid archive member") from None

        start = position + 60
        end = start + size
        if end > len(package_data) or name in members:
            raise RuntimeError("pinned GNU coreutils package has invalid archive bounds")
        members[name] = package_data[start:end]
        position = end + size % 2
    if position != len(package_data):
        raise RuntimeError("pinned GNU coreutils package has invalid archive padding")
    return members


def _tar_file(archive_data: bytes, name: str, size_limit: int) -> tuple[bytes, int]:
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_data), mode="r:*") as archive:
            member = archive.getmember(name)
            if not member.isfile() or member.size > size_limit:
                raise RuntimeError("pinned GNU coreutils package contains an invalid file")
            stream = archive.extractfile(member)
            if stream is None:
                raise RuntimeError("pinned GNU coreutils package file cannot be read")
            with stream:
                data = stream.read(member.size + 1)
    except (KeyError, OSError, tarfile.TarError, EOFError):
        raise RuntimeError("pinned GNU coreutils package has an invalid tar archive") from None
    if len(data) != member.size:
        raise RuntimeError("pinned GNU coreutils package contains a truncated file")
    return data, member.mode


def _verify_package(package_data: bytes, package: Package, architecture: str) -> bytes:
    members = _ar_members(package_data)
    if members.get("debian-binary") != b"2.0\n":
        raise RuntimeError("pinned GNU coreutils package has an unsupported format")
    control_archive = members.get("control.tar.xz")
    data_archive = members.get("data.tar.xz")
    if control_archive is None or data_archive is None:
        raise RuntimeError("pinned GNU coreutils package is missing an expected archive")

    control_data, _ = _tar_file(control_archive, "./control", 128 * 1024)
    control_fields = {}
    for line in control_data.decode("utf-8").splitlines():
        if line and not line[0].isspace() and ": " in line:
            key, value = line.split(": ", 1)
            control_fields[key] = value
    if (control_fields.get("Package") != "coreutils"
            or control_fields.get("Version") != package.version
            or control_fields.get("Architecture") != architecture):
        raise RuntimeError("pinned GNU coreutils package metadata does not match its pin")

    timeout_data, timeout_mode = _tar_file(
        data_archive, "./usr/bin/timeout", 2 * 1024 * 1024)
    if timeout_mode & 0o111 == 0:
        raise RuntimeError("pinned GNU timeout package binary is not executable")
    return timeout_data


def extract_verified_timeout(destination: pathlib.Path) -> pathlib.Path:
    """Download the matching pinned package and extract only its timeout binary."""
    machine = platform.machine().lower()
    architecture = ARCHITECTURES.get(machine)
    if architecture is None:
        raise RuntimeError(
            f"no integrity-pinned GNU timeout fixture is available for {machine or 'unknown'}"
        )

    package = PACKAGES[architecture]
    package_data = _download(package)
    timeout_data = _verify_package(package_data, package, architecture)

    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    timeout_path = destination / "usr" / "bin" / "timeout"
    timeout_path.parent.mkdir(mode=0o700, parents=True)
    with timeout_path.open("xb") as output:
        output.write(timeout_data)
    timeout_path.chmod(stat.S_IREAD | stat.S_IEXEC)
    return timeout_path
