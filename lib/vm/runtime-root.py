"""Stable, owner-enrollment-independent minimal virtiofs root verification API."""
import hashlib
import json
import os
import pathlib
import re
import stat
import sys

RECIPE_SHA256 = "d646d2730c278a3f21b0cd1e8bc8206d25fab14744c2552cbcfbc94041d52c97"
LEGACY_RECIPE_SHA256 = "bb8224012d059c5edae4d0a3c2f2331f067c1a3078eac398720c45b55ad3156f"
ROOT = pathlib.Path("/usr/lib/little-mester-vm/virtiofs-root")
RECIPE = ROOT.parent / "profile-virtiofs-root.json"


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise RuntimeError("duplicate minimal-root manifest field")
        result[key] = value
    return result


def _read(path, mode, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1
                or not 0 < info.st_size <= limit):
            raise RuntimeError("unsafe minimal-root file metadata")
        payload = bytearray()
        while len(payload) <= limit:
            block = os.read(fd, min(65536, limit + 1 - len(payload)))
            if not block:
                break
            payload.extend(block)
        if len(payload) != info.st_size:
            raise RuntimeError("minimal-root file changed during verification")
        return bytes(payload)
    finally:
        os.close(fd)


def verify(root=ROOT, recipe=RECIPE):
    """Verify the pinned recipe and every root entry; never repair or repin."""
    root, recipe = pathlib.Path(root), pathlib.Path(recipe)
    for parent in (root.parent, recipe.parent):
        for path in (parent, *parent.parents):
            info = os.lstat(path)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022):
                raise RuntimeError("minimal-root ancestry is not protected")
    if hashlib.sha256(_read(recipe, 0o644, 4096)).hexdigest() != RECIPE_SHA256:
        raise RuntimeError("minimal-root recipe differs from the pinned contract")
    info = os.lstat(root)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o555):
        raise RuntimeError("unsafe minimal-root directory")
    manifest = json.loads(_read(root / "manifest.json", 0o444, 256 * 1024),
                          object_pairs_hook=_pairs)
    if (type(manifest) is not dict
            or set(manifest) != {"schema_version", "recipe_sha256", "entries"}
            or type(manifest["schema_version"]) is not int
            or manifest["schema_version"] != 1
            or manifest["recipe_sha256"] not in (RECIPE_SHA256, LEGACY_RECIPE_SHA256)
            or type(manifest["entries"]) is not list):
        raise RuntimeError("invalid minimal-root manifest")
    expected = {}
    fields = {"directory": {"path", "type", "mode"},
              "file": {"path", "type", "mode", "size", "sha256"},
              "character-device": {"path", "type", "mode", "major", "minor"}}
    for row in manifest["entries"]:
        if (type(row) is not dict or type(row.get("path")) is not str
                or not row["path"].startswith("/") or row["path"].startswith("//")
                or pathlib.PurePosixPath(row["path"]).as_posix() != row["path"]
                or ".." in pathlib.PurePosixPath(row["path"]).parts
                or row["path"] in ("/", "/manifest.json") or row["path"] in expected
                or type(row.get("type")) is not str
                or fields.get(row["type"]) != set(row) or type(row.get("mode")) is not int):
            raise RuntimeError("invalid minimal-root manifest entry")
        expected[row["path"]] = row
    required_executables = ["/usr/bin/virtiofsd"]
    if manifest["recipe_sha256"] == LEGACY_RECIPE_SHA256:
        required_executables.extend(("/usr/bin/newuidmap", "/usr/bin/newgidmap"))
    for path in required_executables:
        if expected.get(path, {}).get("type") != "file" or expected[path]["mode"] != 0o555:
            raise RuntimeError("minimal-root executable is missing")
    if (manifest["recipe_sha256"] == RECIPE_SHA256
            and any(path in expected for path in ("/usr/bin/newuidmap", "/usr/bin/newgidmap"))):
        raise RuntimeError("new minimal root must not include namespace mapping helpers")
    for path in ("/dev", "/etc", "/proc", "/run", "/tmp", "/usr", "/usr/bin",
                 "/workspace", "/run/profile"):
        if expected.get(path) != {"path": path, "type": "directory", "mode": 0o555}:
            raise RuntimeError("minimal-root directory is missing")
    if expected.get("/dev/null") != {"path": "/dev/null", "type": "character-device",
                                     "mode": 0o666, "major": 1, "minor": 3}:
        raise RuntimeError("minimal-root null device is invalid")
    actual = set()
    for current, directories, files in os.walk(root, followlinks=False):
        for name in directories + files:
            path = pathlib.Path(current) / name
            logical = "/" + path.relative_to(root).as_posix()
            if logical == "/manifest.json":
                continue
            row = expected.get(logical)
            info = os.lstat(path)
            if (row is None or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != row["mode"]):
                raise RuntimeError("minimal-root entry differs from manifest")
            if row["type"] == "directory":
                valid = stat.S_ISDIR(info.st_mode) and row["mode"] == 0o555
            elif row["type"] == "file":
                valid = (stat.S_ISREG(info.st_mode) and info.st_size == row["size"]
                         and row["mode"] in (0o444, 0o555) and type(row["size"]) is int
                         and 0 < row["size"] <= 128 * 1024 * 1024
                         and type(row["sha256"]) is str
                         and re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
                         and hashlib.sha256(_read(path, row["mode"], row["size"])).hexdigest()
                         == row["sha256"])
            else:
                valid = (logical == "/dev/null" and stat.S_ISCHR(info.st_mode)
                         and type(row["major"]) is int and type(row["minor"]) is int
                         and os.major(info.st_rdev) == 1 and os.minor(info.st_rdev) == 3)
            if not valid:
                raise RuntimeError("minimal-root entry verification failed")
            actual.add(logical)
    if actual != set(expected):
        raise RuntimeError("minimal-root inventory differs from manifest")


def main(arguments=None):
    """Run the version probe only inside the exact pinned minimal root."""
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments != ["probe-virtiofsd"]:
        return 64
    try:
        os.chroot(ROOT)
        os.chdir("/")
        os.execve("/usr/bin/virtiofsd", ["/usr/bin/virtiofsd", "--version"],
                  {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"})
    except OSError:
        return 126
    return 126


if __name__ == "__main__":
    raise SystemExit(main())
