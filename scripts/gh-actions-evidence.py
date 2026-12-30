#!/usr/bin/env python3
"""Read-only, bounded GitHub Actions evidence collection.

Online operations read only GH_TOKEN from an explicitly supplied absolute
secrets.env path. Offline archive-list, archive-extract, and search operations
do not access credentials. Raw log and artifact archives are downloaded into an
unlinked temporary file, then rewritten as private archives containing only
text entries with URLs, known credentials, and token-like values redacted. It
never dispatches, reruns, cancels, or edits a workflow.

Examples:
  gh-actions-evidence.py --secrets-file /workspace/secrets.env runs --pr 25
  gh-actions-evidence.py --secrets-file /workspace/secrets.env inspect --run-id 123
  gh-actions-evidence.py archive-list --archive run-123/job-456-logs-sanitized.zip
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import os
import pathlib
import re
import shlex
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterable
from typing import Any

DEFAULT_REPO = pathlib.Path(__file__).resolve().parent.parent


def default_evidence_root() -> pathlib.Path:
    """Choose the app-private evidence directory under the user's XDG state home."""
    raw_state_home = os.environ.get("XDG_STATE_HOME", "")
    state_home = pathlib.Path(raw_state_home) if raw_state_home else pathlib.Path.home() / ".local" / "state"
    if not state_home.is_absolute():
        state_home = pathlib.Path.home() / ".local" / "state"
    return state_home / "little-mester" / "gh-actions-evidence"


DEFAULT_EVIDENCE_ROOT = default_evidence_root()
APPROVED_EVIDENCE_ROOT = DEFAULT_EVIDENCE_ROOT
ACTIVE_EVIDENCE_ROOT: pathlib.Path | None = None
ACTIVE_EVIDENCE_ROOT_FD: int | None = None
API_ROOT = "https://api.github.com"
API_VERSION = "2022-11-28"
MAX_API_BYTES = 20 * 1024 * 1024
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_MEMBER_BYTES = 12 * 1024 * 1024
MAX_TOTAL_MEMBER_BYTES = 200 * 1024 * 1024
MAX_DOWNLOAD_REDIRECTS = 4

RUN_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
GITHUB_LOG_TIMESTAMP_PREFIX_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z\s+")
TOKEN_ASSIGNMENT_RE = re.compile(r"^\s*(?:export\s+)?GH_TOKEN\s*=\s*(.*?)\s*$")
TOKEN_LIKE_RE = re.compile(
    r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b"
)
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
QUERY_VALUE_RE = re.compile(r"(?i)([?&][A-Za-z0-9_.~-]+)=([^&#\s]+)")
SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b[\w.-]*(?:token|secret|password|passwd|api[_-]?key|authorization|credential)"
    r"[\w.-]*\b\s*(?:=|:)\s*)([^\s,;]+)"
)


class EvidenceError(Exception):
    """An expected, sanitized operational error."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from forwarding authenticated headers through redirects."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int,
                         msg: str, headers: Any, newurl: str) -> None:
        return None


def validate_repo(path: pathlib.Path) -> pathlib.Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise EvidenceError("repository root is not a directory")
    return resolved


def within(path: pathlib.Path, root: pathlib.Path) -> bool:
    try:
        candidate = absolute_path_without_parent_traversal(path, "evidence path")
        approved_root = absolute_path_without_parent_traversal(root, "evidence root")
        candidate.resolve(strict=False).relative_to(approved_root.resolve())
        return True
    except (EvidenceError, OSError, ValueError):
        return False


def absolute_path_without_parent_traversal(path: pathlib.Path, label: str) -> pathlib.Path:
    expanded = path.expanduser()
    if ".." in expanded.parts:
        raise EvidenceError(f"{label} contains an unsafe parent component")
    return pathlib.Path(os.path.abspath(expanded))


def within_lexical(path: pathlib.Path, root: pathlib.Path) -> bool:
    try:
        absolute_path_without_parent_traversal(path, "evidence path").relative_to(
            absolute_path_without_parent_traversal(root, "evidence root"))
        return True
    except (EvidenceError, OSError, ValueError):
        return False


def reject_symlink_components(path: pathlib.Path) -> None:
    absolute = absolute_path_without_parent_traversal(path, "evidence path")
    current = pathlib.Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise EvidenceError("cannot inspect evidence directory path safely") from None
        if stat.S_ISLNK(info.st_mode):
            raise EvidenceError("evidence directory path contains a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise EvidenceError("evidence directory path contains a non-directory component")


def _ensure_private_dir_by_path(path: pathlib.Path) -> pathlib.Path:
    try:
        path = absolute_path_without_parent_traversal(path, "evidence directory path")
        reject_symlink_components(path)
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        reject_symlink_components(path)
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise EvidenceError("evidence directory permissions are not private")
        return path
    except EvidenceError:
        raise
    except OSError:
        raise EvidenceError("cannot prepare private evidence directory") from None


def _evidence_relative_path(path: pathlib.Path) -> pathlib.PurePath:
    if ACTIVE_EVIDENCE_ROOT is None or ACTIVE_EVIDENCE_ROOT_FD is None:
        raise EvidenceError("private evidence root is not pinned")
    absolute = absolute_path_without_parent_traversal(path, "evidence path")
    try:
        relative = absolute.relative_to(ACTIVE_EVIDENCE_ROOT)
    except ValueError:
        raise EvidenceError("evidence path is outside the pinned private root") from None
    if any(part in ("", ".", "..") for part in relative.parts):
        raise EvidenceError("evidence path has an unsafe component")
    return relative


def _assert_active_evidence_root() -> None:
    if ACTIVE_EVIDENCE_ROOT is None or ACTIVE_EVIDENCE_ROOT_FD is None:
        return
    try:
        reject_symlink_components(ACTIVE_EVIDENCE_ROOT)
        named = ACTIVE_EVIDENCE_ROOT.lstat()
        opened = os.fstat(ACTIVE_EVIDENCE_ROOT_FD)
    except (EvidenceError, OSError):
        raise EvidenceError("pinned evidence root is no longer available") from None
    if (not stat.S_ISDIR(named.st_mode) or named.st_uid != os.getuid()
            or stat.S_IMODE(named.st_mode) != 0o700
            or (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino)):
        raise EvidenceError("evidence root changed after it was validated")


def _open_directory_path_without_symlinks(path: pathlib.Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    current_fd: int | None = None
    try:
        path = absolute_path_without_parent_traversal(path, "evidence directory path")
        current_fd = os.open(path.anchor, flags)
        for component in path.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        if current_fd is None:
            raise OSError("evidence root has no directory descriptor")
        result = current_fd
        current_fd = None
        return result
    except OSError:
        raise EvidenceError("cannot pin evidence directory without following symlinks") from None
    finally:
        if current_fd is not None:
            os.close(current_fd)


def _open_evidence_directory(path: pathlib.Path, *, create: bool) -> int:
    if ACTIVE_EVIDENCE_ROOT is None or ACTIVE_EVIDENCE_ROOT_FD is None:
        absolute = absolute_path_without_parent_traversal(path, "evidence directory path")
        return _open_directory_path_without_symlinks(absolute)

    _assert_active_evidence_root()
    relative = _evidence_relative_path(path)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    current_fd = os.dup(ACTIVE_EVIDENCE_ROOT_FD)
    try:
        root_info = os.fstat(current_fd)
        if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid()
                or stat.S_IMODE(root_info.st_mode) != 0o700):
            raise EvidenceError("evidence root permissions are not private")
        for component in relative.parts:
            try:
                next_fd = os.open(component, flags, dir_fd=current_fd)
            except FileNotFoundError:
                if not create:
                    raise EvidenceError("private evidence directory is unavailable") from None
                try:
                    os.mkdir(component, mode=0o700, dir_fd=current_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(component, flags, dir_fd=current_fd)
            info = os.fstat(next_fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                os.close(next_fd)
                raise EvidenceError("evidence directory permissions are not private")
            os.close(current_fd)
            current_fd = next_fd
        _assert_active_evidence_root()
        result = current_fd
        current_fd = -1
        return result
    except EvidenceError:
        raise
    except OSError:
        raise EvidenceError("cannot open private evidence directory safely") from None
    finally:
        if current_fd >= 0:
            os.close(current_fd)


def ensure_private_dir(path: pathlib.Path) -> pathlib.Path:
    if ACTIVE_EVIDENCE_ROOT is None or ACTIVE_EVIDENCE_ROOT_FD is None:
        return _ensure_private_dir_by_path(path)
    absolute = absolute_path_without_parent_traversal(path, "evidence directory path")
    try:
        absolute.relative_to(ACTIVE_EVIDENCE_ROOT)
    except ValueError:
        raise EvidenceError("evidence directory is outside the pinned private root") from None
    fd = _open_evidence_directory(absolute, create=True)
    os.close(fd)
    return absolute


def prepare_evidence_root(path: pathlib.Path, allow_outside: bool) -> pathlib.Path:
    global ACTIVE_EVIDENCE_ROOT, ACTIVE_EVIDENCE_ROOT_FD
    candidate = path.expanduser()
    if not candidate.is_absolute():
        candidate = pathlib.Path.cwd() / candidate
    resolved = absolute_path_without_parent_traversal(candidate, "evidence root")
    if not allow_outside and not within_lexical(resolved, APPROVED_EVIDENCE_ROOT):
        raise EvidenceError("evidence root must remain under the approved XDG state directory")
    private = _ensure_private_dir_by_path(resolved)
    root_fd = _open_directory_path_without_symlinks(private)
    info = os.fstat(root_fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        os.close(root_fd)
        raise EvidenceError("evidence directory permissions are not private")
    old_fd = ACTIVE_EVIDENCE_ROOT_FD
    ACTIVE_EVIDENCE_ROOT = private
    ACTIVE_EVIDENCE_ROOT_FD = root_fd
    if old_fd is not None:
        os.close(old_fd)
    return private


def resolve_input_path(value: pathlib.Path, evidence_root: pathlib.Path) -> pathlib.Path:
    _assert_active_evidence_root()
    path = absolute_path_without_parent_traversal(value, "input path")
    if not within_lexical(path, evidence_root):
        raise EvidenceError("input path is outside the private evidence root")
    reject_symlink_components(path.parent)
    try:
        info = path.lstat()
    except OSError:
        raise EvidenceError("input path is unavailable inside the private evidence root") from None
    if not stat.S_ISREG(info.st_mode) and not stat.S_ISDIR(info.st_mode):
        raise EvidenceError("input path is not a regular file or directory")
    if ACTIVE_EVIDENCE_ROOT_FD is not None:
        _evidence_relative_path(path)
    return path


def read_evidence_file(path: pathlib.Path, *,
                       max_bytes: int = MAX_TOTAL_MEMBER_BYTES) -> bytes:
    """Read an evidence file through a descriptor rooted beneath pinned XDG state."""
    absolute = absolute_path_without_parent_traversal(path, "input path")
    parent_fd: int | None = None
    file_fd: int | None = None
    try:
        if ACTIVE_EVIDENCE_ROOT_FD is not None:
            _assert_active_evidence_root()
            _evidence_relative_path(absolute)
            parent_fd = _open_evidence_directory(absolute.parent, create=False)
            file_fd = os.open(
                absolute.name,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=parent_fd,
            )
        else:
            reject_symlink_components(absolute.parent)
            file_fd = os.open(
                absolute,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            )
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise EvidenceError("evidence input is not a private regular file")
        if before.st_size > max_bytes:
            raise EvidenceError("evidence input exceeds the supported size limit")
        chunks = bytearray()
        while len(chunks) <= max_bytes:
            block = os.read(file_fd, min(1024 * 1024, max_bytes + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        after = os.fstat(file_fd)
        if (len(chunks) != before.st_size or after.st_size != before.st_size
                or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
                or after.st_nlink != 1):
            raise EvidenceError("evidence input changed while being read")
        _assert_active_evidence_root()
        return bytes(chunks)
    except EvidenceError:
        raise
    except OSError:
        raise EvidenceError("cannot open evidence input safely beneath the private root") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd is not None:
            os.close(parent_fd)


def output_path(value: pathlib.Path, evidence_root: pathlib.Path) -> pathlib.Path:
    _assert_active_evidence_root()
    path = value.expanduser()
    if not path.is_absolute():
        path = evidence_root / path
    absolute = absolute_path_without_parent_traversal(path, "output path")
    if not within_lexical(absolute, evidence_root):
        raise EvidenceError("output path is outside the private evidence root")
    if ACTIVE_EVIDENCE_ROOT_FD is not None:
        _evidence_relative_path(absolute)
    return absolute


def resolve_secret_file(explicit: pathlib.Path | None) -> pathlib.Path:
    if explicit is None:
        raise EvidenceError("online commands require --secrets-file with an absolute path")
    if not explicit.is_absolute():
        raise EvidenceError("--secrets-file must be an absolute path")
    try:
        path = explicit.resolve(strict=True)
    except OSError:
        raise EvidenceError("the explicitly configured secrets file is unavailable") from None
    if not path.is_file():
        raise EvidenceError("the explicitly configured secrets path is not a regular file")
    return path


def parse_gh_token(secret_file: pathlib.Path) -> str:
    """Parse the one permitted assignment; never evaluate or display the file."""
    values: list[str] = []
    try:
        with secret_file.open("r", encoding="utf-8") as source:
            for line in source:
                match = TOKEN_ASSIGNMENT_RE.match(line)
                if not match:
                    continue
                raw = match.group(1)
                try:
                    fields = shlex.split(raw, comments=True, posix=True)
                except ValueError:
                    raise EvidenceError("GH_TOKEN assignment could not be parsed safely") from None
                if len(fields) != 1 or not fields[0]:
                    raise EvidenceError("GH_TOKEN assignment is empty or ambiguous")
                values.append(fields[0])
    except EvidenceError:
        raise
    except (OSError, UnicodeError):
        raise EvidenceError("cannot read configured secrets file") from None
    if len(values) != 1:
        raise EvidenceError("configured secrets file must contain exactly one GH_TOKEN assignment")
    token = values[0]
    if "\n" in token or "\r" in token or "\x00" in token:
        raise EvidenceError("GH_TOKEN assignment contains invalid characters")
    return token


def sanitize_text(text: str, secrets: Iterable[str] = ()) -> str:
    for value in secrets:
        if value:
            text = text.replace(value, "[REDACTED_TOKEN]")
    text = URL_RE.sub("[REDACTED_URL]", text)
    text = QUERY_VALUE_RE.sub(r"\1=[REDACTED]", text)
    text = SECRET_ASSIGNMENT_RE.sub(r"\1[REDACTED]", text)
    return TOKEN_LIKE_RE.sub("[REDACTED_TOKEN]", text)


def bounded_line(text: str, limit: int, secrets: Iterable[str]) -> str:
    cleaned = sanitize_text(text, secrets)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit] + f" [line truncated; chars={len(cleaned)}]"


def clean_member_name(name: str, secrets: Iterable[str]) -> str | None:
    name = sanitize_text(name, secrets).replace("\\", "/")
    parts = pathlib.PurePosixPath(name).parts
    if not parts or name.startswith("/") or any(part in ("", ".", "..") for part in parts):
        return None
    if any("\x00" in part for part in parts):
        return None
    return pathlib.PurePosixPath(*parts).as_posix()


def validate_id(value: str, label: str) -> str:
    if not RUN_ID_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{label} must be a positive decimal ID")
    return value


def validate_sha(value: str) -> str:
    if not SHA_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("SHA must be exactly 40 hexadecimal characters")
    return value.lower()


def validate_status(value: str) -> str:
    allowed = {"queued", "requested", "waiting", "pending", "in_progress", "completed"}
    if value not in allowed:
        raise argparse.ArgumentTypeError("unsupported Actions run status")
    return value


def trusted_redirect(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host in {
        "pipelines.actions.githubusercontent.com",
        "results-receiver.actions.githubusercontent.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }:
        return True
    if host.endswith((".actions.githubusercontent.com", ".githubusercontent.com")):
        return True
    if re.fullmatch(r"github-[a-z0-9-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", host):
        return True
    return bool(re.fullmatch(r"productionresults[a-z0-9-]*\.blob\.core\.windows\.net", host))


class GitHubAPI:
    def __init__(self, owner_repo: str, token: str, secrets: Iterable[str]):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", owner_repo):
            raise EvidenceError("repository must be owner/name")
        self.owner_repo = owner_repo
        self.base = f"{API_ROOT}/repos/{owner_repo}"
        self.token = token
        self.secrets = tuple(value for value in secrets if value)
        self.opener = urllib.request.build_opener(NoRedirectHandler())
        self.api_headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "little-mester-read-only-ci-evidence",
            "Authorization": f"Bearer {token}",
        }

    def _api_url(self, path: str) -> str:
        if not path.startswith("/") or "\r" in path or "\n" in path:
            raise EvidenceError("invalid API path")
        return self.base + path

    def get_json(self, path: str) -> dict[str, Any]:
        url = self._api_url(path)
        req = urllib.request.Request(url, headers=self.api_headers, method="GET")
        try:
            with self.opener.open(req, timeout=30) as response:
                data = response.read(MAX_API_BYTES + 1)
        except urllib.error.HTTPError as error:
            raise EvidenceError(f"GitHub API returned HTTP {error.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise EvidenceError("GitHub API request failed (details suppressed)") from None
        if len(data) > MAX_API_BYTES:
            raise EvidenceError("GitHub API response exceeded the configured size limit")
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeError):
            raise EvidenceError("GitHub API returned invalid JSON") from None
        if not isinstance(parsed, dict):
            raise EvidenceError("GitHub API returned an unexpected response")
        return parsed

    def get_json_list(self, path: str) -> list[dict[str, Any]]:
        url = self._api_url(path)
        req = urllib.request.Request(url, headers=self.api_headers, method="GET")
        try:
            with self.opener.open(req, timeout=30) as response:
                data = response.read(MAX_API_BYTES + 1)
        except urllib.error.HTTPError as error:
            raise EvidenceError(f"GitHub API returned HTTP {error.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise EvidenceError("GitHub API request failed (details suppressed)") from None
        if len(data) > MAX_API_BYTES:
            raise EvidenceError("GitHub API response exceeded the configured size limit")
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeError):
            raise EvidenceError("GitHub API returned invalid JSON") from None
        if not isinstance(parsed, list):
            raise EvidenceError("GitHub API returned an unexpected list response")
        return parsed

    def download_archive(self, path: str, temp_dir: pathlib.Path,
                         max_bytes: int = MAX_ARCHIVE_BYTES) -> tuple[bytes, str, str]:
        """Download to a private temporary file; never forward Authorization on redirects."""
        start_url = self._api_url(path)
        request = urllib.request.Request(start_url, headers=self.api_headers, method="GET")
        current_url: str | None = None
        response: Any | None = None
        temp_dir_fd: int | None = None
        try:
            if ACTIVE_EVIDENCE_ROOT_FD is not None:
                temp_dir_fd = _open_evidence_directory(temp_dir, create=False)
                private_temp_dir = pathlib.Path(f"/proc/self/fd/{temp_dir_fd}")
            else:
                private_temp_dir = ensure_private_dir(temp_dir)
            response = self.opener.open(request, timeout=45)
        except urllib.error.HTTPError as error:
            if error.code not in (301, 302, 303, 307, 308):
                if temp_dir_fd is not None:
                    os.close(temp_dir_fd)
                raise EvidenceError(f"archive API returned HTTP {error.code}") from None
            location = error.headers.get("Location")
            if not location:
                if temp_dir_fd is not None:
                    os.close(temp_dir_fd)
                raise EvidenceError("archive API redirect had no Location header") from None
            current_url = urllib.parse.urljoin(start_url, location)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            if temp_dir_fd is not None:
                os.close(temp_dir_fd)
            raise EvidenceError("archive API request failed (details suppressed)") from None

        temp_path: pathlib.Path | None = None
        content_type = "unknown"
        try:
            fd, name = tempfile.mkstemp(prefix=".actions-download-", dir=private_temp_dir)
            temp_path = pathlib.Path(name)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as sink:
                if response is not None:
                    with response:
                        candidate_type = response.headers.get("Content-Type", "unknown").split(";", 1)[0].lower()
                        content_type = candidate_type if re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", candidate_type) else "unknown"
                        self._copy_limited(response, sink, max_bytes)
                else:
                    for _ in range(MAX_DOWNLOAD_REDIRECTS):
                        assert current_url is not None
                        if not trusted_redirect(current_url):
                            host = urllib.parse.urlsplit(current_url).hostname or "unknown"
                            raise EvidenceError(f"untrusted archive redirect host: {host}")
                        # Deliberately omit Authorization, cookies, and API headers here.
                        redirect_req = urllib.request.Request(
                            current_url,
                            headers={"User-Agent": "little-mester-read-only-ci-evidence"},
                            method="GET",
                        )
                        try:
                            response = self.opener.open(redirect_req, timeout=60)
                        except urllib.error.HTTPError as error:
                            if error.code not in (301, 302, 303, 307, 308):
                                raise EvidenceError(f"signed archive request returned HTTP {error.code}") from None
                            location = error.headers.get("Location")
                            if not location:
                                raise EvidenceError("signed archive redirect had no Location header") from None
                            current_url = urllib.parse.urljoin(current_url, location)
                            continue
                        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                            raise EvidenceError("signed archive request failed (details suppressed)") from None
                        with response:
                            candidate_type = response.headers.get("Content-Type", "unknown").split(";", 1)[0].lower()
                            content_type = candidate_type if re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", candidate_type) else "unknown"
                            self._copy_limited(response, sink, max_bytes)
                        break
                    else:
                        raise EvidenceError("archive redirect limit exceeded")
                sink.flush()
            with temp_path.open("rb") as source:
                data = source.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise EvidenceError("download exceeded the configured size limit")
            _assert_active_evidence_root()
            final_host = urllib.parse.urlsplit(current_url).hostname if current_url else "api.github.com"
            return data, final_host or "api.github.com", content_type
        except EvidenceError:
            raise
        except (OSError, ValueError, TypeError):
            raise EvidenceError("archive download or temporary-file operation failed") from None
        finally:
            if response is not None:
                try:
                    response.close()
                except OSError:
                    pass
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if temp_dir_fd is not None:
                os.close(temp_dir_fd)

    @staticmethod
    def _copy_limited(response: Any, sink: Any, max_bytes: int) -> None:
        total = 0
        while True:
            block = response.read(1024 * 1024)
            if not block:
                break
            total += len(block)
            if total > max_bytes:
                raise EvidenceError("download exceeded the configured size limit")
            sink.write(block)


def private_write(path: pathlib.Path, data: bytes) -> None:
    path = absolute_path_without_parent_traversal(path, "output path")
    if ACTIVE_EVIDENCE_ROOT_FD is not None:
        absolute = path
        parent_fd = _open_evidence_directory(absolute.parent, create=True)
        fd: int | None = None
        created = False
        complete = False
        try:
            if not absolute.name or absolute.name in (".", ".."):
                raise EvidenceError("evidence output path has an unsafe filename")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(absolute.name, flags, 0o600, dir_fd=parent_fd)
            created = True
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as output:
                fd = None
                output.write(data)
            complete = True
            _assert_active_evidence_root()
            return
        except FileExistsError:
            raise EvidenceError("refusing to overwrite an existing evidence file") from None
        except EvidenceError:
            raise
        except OSError:
            raise EvidenceError("cannot write private evidence file") from None
        finally:
            if fd is not None:
                os.close(fd)
            if created and not complete:
                try:
                    os.unlink(absolute.name, dir_fd=parent_fd)
                except OSError:
                    pass
            os.close(parent_fd)
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
    except FileExistsError:
        raise EvidenceError("refusing to overwrite an existing evidence file") from None
    except OSError:
        raise EvidenceError("cannot write private evidence file") from None


def read_archive_safely(data: bytes, secrets: Iterable[str]) -> tuple[bytes, list[dict[str, Any]]]:
    """Return a rebuilt archive with only sanitized UTF-8 text members."""
    if not data.startswith(b"PK"):
        raise EvidenceError(
            f"download payload was not a ZIP archive (bytes={len(data)}, zip_signature=false)"
        )
    source = io.BytesIO(data)
    dest = io.BytesIO()
    manifest: list[dict[str, Any]] = []
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(source, "r") as zin, zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                if info.is_dir():
                    continue
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    manifest.append({"member": sanitize_text(info.filename, secrets), "status": "skipped_symlink"})
                    continue
                safe_name = clean_member_name(info.filename, secrets)
                if safe_name is None:
                    manifest.append({"member": "[unsafe-name-redacted]", "status": "skipped_unsafe_name"})
                    continue
                if info.file_size > MAX_MEMBER_BYTES:
                    manifest.append({"member": safe_name, "status": "skipped_member_size_limit"})
                    continue
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_TOTAL_MEMBER_BYTES:
                    raise EvidenceError("archive uncompressed size exceeded the configured limit")
                try:
                    raw = zin.read(info)
                except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
                    manifest.append({"member": safe_name, "status": "skipped_unreadable"})
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    manifest.append({"member": safe_name, "status": "skipped_non_utf8_binary"})
                    continue
                cleaned = sanitize_text(text, secrets)
                encoded = cleaned.encode("utf-8")
                zout.writestr(safe_name, encoded)
                manifest.append({"member": safe_name, "status": "saved_sanitized_text", "bytes": len(encoded)})
    except EvidenceError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
        raise EvidenceError(
            f"download was not a valid bounded ZIP archive (bytes={len(data)}, zip_signature=true)"
        ) from None
    if not any(item["status"] == "saved_sanitized_text" for item in manifest):
        raise EvidenceError("archive contained no safe UTF-8 text members")
    return dest.getvalue(), manifest


def sanitize_download(data: bytes, secrets: Iterable[str], *, content_type: str,
                      plain_text_member: str | None = None) -> tuple[bytes, list[dict[str, Any]]]:
    """Sanitize a ZIP, or wrap a plain-text job log as one sanitized ZIP member."""
    if data.startswith(b"PK"):
        return read_archive_safely(data, secrets)
    if plain_text_member and content_type in {"text/plain", "application/octet-stream"}:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise EvidenceError(
                f"download payload was not a supported text/ZIP response (bytes={len(data)}, content_type={content_type})"
            ) from None
        if "\x00" in text or re.match(r"(?is)^\s*(?:<!doctype\s+html|<html|<\?xml|<error\b)", text):
            raise EvidenceError(
                f"download payload was not a supported text/ZIP response (bytes={len(data)}, content_type={content_type})"
            )
        safe_name = clean_member_name(plain_text_member, secrets)
        if safe_name is None:
            raise EvidenceError("plain-text log member name was unsafe")
        cleaned = sanitize_text(text, secrets).encode("utf-8")
        destination = io.BytesIO()
        with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(safe_name, cleaned)
        return destination.getvalue(), [{"member": safe_name, "status": "saved_sanitized_text", "bytes": len(cleaned)}]
    raise EvidenceError(
        f"download payload was not a ZIP archive (bytes={len(data)}, content_type={content_type})"
    )


def compact_run(run: dict[str, Any]) -> dict[str, Any]:
    prs = []
    for pr in run.get("pull_requests") or []:
        head = pr.get("head") or {}
        base = pr.get("base") or {}
        prs.append({
            "number": pr.get("number"),
            "head_ref": head.get("ref"),
            "head_sha": head.get("sha"),
            "head_repo": (head.get("repo") or {}).get("full_name"),
            "base_ref": base.get("ref"),
            "base_sha": base.get("sha"),
            "base_repo": (base.get("repo") or {}).get("full_name"),
        })
    return {
        "repository": (run.get("repository") or {}).get("full_name"),
        "workflow_name": run.get("name"),
        "workflow_path": run.get("path"),
        "run_id": run.get("id"),
        "run_number": run.get("run_number"),
        "run_attempt": run.get("run_attempt"),
        "status": run.get("status"),
        "conclusion": run.get("conclusion"),
        "event": run.get("event"),
        "head_branch": run.get("head_branch"),
        "head_sha": run.get("head_sha"),
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
        "pull_requests": prs,
    }


def compact_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "job_id": job.get("id"),
        "run_id": job.get("run_id"),
        "run_attempt": job.get("run_attempt"),
        "head_sha": job.get("head_sha"),
        "name": job.get("name"),
        "status": job.get("status"),
        "conclusion": job.get("conclusion"),
        "started_at": job.get("started_at"),
        "completed_at": job.get("completed_at"),
        "steps": [
            {"number": step.get("number"), "name": step.get("name"),
             "status": step.get("status"), "conclusion": step.get("conclusion")}
            for step in job.get("steps") or []
        ],
    }


def run_dir(root: pathlib.Path, run_id: str, attempt: int | str) -> pathlib.Path:
    return ensure_private_dir(root / f"run-{run_id}-attempt-{attempt}")


def page_path(path: str, params: dict[str, Any]) -> str:
    return path + "?" + urllib.parse.urlencode(params)


def list_runs(api: GitHubAPI, args: argparse.Namespace) -> int:
    path = "/actions/runs"
    if args.workflow:
        workflow = args.workflow.strip("/")
        if workflow.startswith(".github/workflows/"):
            workflow = pathlib.PurePosixPath(workflow).name
        if not workflow or ".." in pathlib.PurePosixPath(workflow).parts:
            raise EvidenceError("invalid workflow selector")
        path = "/actions/workflows/" + urllib.parse.quote(workflow, safe="/") + "/runs"
    collected: list[dict[str, Any]] = []
    page = 1
    per_page = 100
    while len(collected) < args.limit and page <= 20:
        params: dict[str, Any] = {"per_page": per_page, "page": page}
        if args.sha:
            params["head_sha"] = args.sha
        if args.event:
            params["event"] = args.event
        if args.status:
            params["status"] = args.status
        response = api.get_json(page_path(path, params))
        batch = response.get("workflow_runs")
        if not isinstance(batch, list):
            raise EvidenceError("workflow-runs response did not contain a run list")
        if not batch:
            break
        for run in batch:
            if args.pr is not None and not any(
                pr.get("number") == args.pr for pr in run.get("pull_requests") or []
            ):
                continue
            if args.sha and (run.get("head_sha") or "").lower() != args.sha.lower():
                continue
            if args.event and run.get("event") != args.event:
                continue
            if args.status and run.get("status") != args.status:
                continue
            collected.append(compact_run(run))
            if len(collected) >= args.limit:
                break
        if len(batch) < per_page:
            break
        page += 1
    print(json.dumps({"count": len(collected), "runs": collected}, separators=(",", ":")))
    return 0


def get_jobs(api: GitHubAPI, run_id: str) -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    page = 1
    while page <= 10:
        response = api.get_json(f"/actions/runs/{run_id}/jobs?per_page=100&page={page}")
        batch = response.get("jobs")
        if not isinstance(batch, list):
            raise EvidenceError("jobs response did not contain a job list")
        jobs.extend(batch)
        if len(batch) < 100:
            return jobs
        page += 1
    raise EvidenceError("job count exceeded the configured pagination limit")


def command_inspect(api: GitHubAPI, root: pathlib.Path, args: argparse.Namespace) -> int:
    run = api.get_json(f"/actions/runs/{args.run_id}")
    jobs = get_jobs(api, args.run_id)
    summary = {"run": compact_run(run), "jobs": [compact_job(job) for job in jobs]}
    if args.save:
        directory = run_dir(root, args.run_id, run.get("run_attempt", 1))
        target = directory / "api-inspection.json"
        if target.exists():
            suffix = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
            target = directory / f"api-inspection-{suffix}.json"
        private_write(target, (json.dumps(summary, indent=2) + "\n").encode())
        summary["saved_summary"] = str(target)
    print(json.dumps(summary, separators=(",", ":")))
    return 0


def command_wait(api: GitHubAPI, args: argparse.Namespace) -> int:
    interval = max(5, min(args.interval, 300))
    timeout = max(0, min(args.timeout, 5400))
    started = time.monotonic()
    polls = 0
    while True:
        run = api.get_json(f"/actions/runs/{args.run_id}")
        polls += 1
        status = run.get("status")
        conclusion = run.get("conclusion")
        print(json.dumps({"poll": polls, "status": status, "conclusion": conclusion}, separators=(",", ":")))
        if status == "completed":
            print(json.dumps({"run": compact_run(run), "waited_seconds": round(time.monotonic() - started)}, separators=(",", ":")))
            return 0
        elapsed = time.monotonic() - started
        if elapsed >= timeout:
            print(json.dumps({"run_id": args.run_id, "status": status, "waited_seconds": round(elapsed), "timeout": True}, separators=(",", ":")))
            return 2
        time.sleep(min(interval, max(0, timeout - elapsed)))


def command_logs(api: GitHubAPI, root: pathlib.Path, args: argparse.Namespace) -> int:
    run = api.get_json(f"/actions/runs/{args.run_id}")
    attempt = run.get("run_attempt", 1)
    jobs = get_jobs(api, args.run_id)
    available = {str(job.get("id")): job for job in jobs}
    output = []
    for job_id in args.job_id:
        job = available.get(job_id)
        if job is None:
            raise EvidenceError(f"job {job_id} does not belong to run {args.run_id}")
        directory = run_dir(root, args.run_id, attempt)
        temp_dir = ensure_private_dir(directory / ".download-tmp")
        downloaded, host, content_type = api.download_archive(
            f"/actions/jobs/{job_id}/logs", temp_dir, MAX_ARCHIVE_BYTES)
        sanitized_zip, manifest = sanitize_download(
            downloaded, api.secrets, content_type=content_type,
            plain_text_member=f"job-{job_id}-plain-log.txt")
        name = f"job-{job_id}-logs-sanitized.zip"
        target = directory / name
        private_write(target, sanitized_zip)
        try:
            temp_dir.rmdir()
        except OSError:
            pass
        output.append({
            "job_id": job_id,
            "job_name": job.get("name"),
            "sanitized_archive": str(target),
            "bytes": len(sanitized_zip),
            "redirect_host": host,
            "content_type": content_type,
            "members": len(manifest),
            "text_members": sum(item["status"] == "saved_sanitized_text" for item in manifest),
            "skipped_members": sum(item["status"] != "saved_sanitized_text" for item in manifest),
        })
    print(json.dumps({"downloaded_jobs": output}, separators=(",", ":")))
    return 0


def list_artifacts(api: GitHubAPI, run_id: str) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    page = 1
    while page <= 10:
        response = api.get_json(f"/actions/runs/{run_id}/artifacts?per_page=100&page={page}")
        batch = response.get("artifacts")
        if not isinstance(batch, list):
            raise EvidenceError("artifacts response did not contain an artifact list")
        values.extend(batch)
        if len(batch) < 100:
            return values
        page += 1
    raise EvidenceError("artifact count exceeded the configured pagination limit")


def command_artifacts(api: GitHubAPI, args: argparse.Namespace) -> int:
    artifacts = list_artifacts(api, args.run_id)
    compact = [{
        "artifact_id": artifact.get("id"),
        "name": sanitize_text(str(artifact.get("name") or ""), api.secrets),
        "size_in_bytes": artifact.get("size_in_bytes"),
        "expired": artifact.get("expired"),
        "created_at": artifact.get("created_at"),
    } for artifact in artifacts]
    print(json.dumps({"run_id": args.run_id, "artifacts": compact}, separators=(",", ":")))
    return 0


def command_artifact_download(api: GitHubAPI, root: pathlib.Path,
                              args: argparse.Namespace) -> int:
    artifacts = list_artifacts(api, args.run_id)
    output = []
    for name in args.name:
        matches = [a for a in artifacts if a.get("name") == name]
        if args.artifact_id:
            matches = [a for a in matches if str(a.get("id")) == args.artifact_id]
        if len(matches) != 1:
            raise EvidenceError("artifact name must identify exactly one artifact in this run")
        artifact = matches[0]
        if artifact.get("expired"):
            raise EvidenceError("selected artifact has expired")
        artifact_id = validate_id(str(artifact.get("id")), "artifact ID")
        directory = ensure_private_dir(root / f"run-{args.run_id}" / "artifacts")
        temp_dir = ensure_private_dir(directory / ".download-tmp")
        downloaded, host, content_type = api.download_archive(
            f"/actions/artifacts/{artifact_id}/zip", temp_dir, MAX_ARCHIVE_BYTES)
        sanitized_zip, manifest = sanitize_download(downloaded, api.secrets, content_type=content_type)
        safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:100] or "artifact"
        target = directory / f"artifact-{artifact_id}-{safe_label}-sanitized.zip"
        private_write(target, sanitized_zip)
        try:
            temp_dir.rmdir()
        except OSError:
            pass
        output.append({
            "artifact_id": artifact_id,
            "name": sanitize_text(name, api.secrets),
            "sanitized_archive": str(target),
            "bytes": len(sanitized_zip),
            "redirect_host": host,
            "content_type": content_type,
            "members": len(manifest),
            "text_members": sum(item["status"] == "saved_sanitized_text" for item in manifest),
            "skipped_members": sum(item["status"] != "saved_sanitized_text" for item in manifest),
            "attempt_attribution": "not provided by artifact metadata",
        })
    print(json.dumps({"downloaded_artifacts": output}, separators=(",", ":")))
    return 0


def archive_members(payload: bytes) -> list[zipfile.ZipInfo]:
    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
            return archive.infolist()
    except (OSError, zipfile.BadZipFile):
        raise EvidenceError("input is not a valid ZIP archive") from None


def command_archive_list(root: pathlib.Path, args: argparse.Namespace,
                         secrets: Iterable[str]) -> int:
    results = []
    for raw_path in args.archive:
        path = resolve_input_path(raw_path, root)
        if not stat.S_ISREG(path.lstat().st_mode) or path.suffix.lower() != ".zip":
            raise EvidenceError("archive input must be a ZIP file under the evidence root")
        payload = read_evidence_file(path, max_bytes=MAX_ARCHIVE_BYTES)
        members = []
        all_infos = [info for info in archive_members(payload) if not info.is_dir()]
        for info in all_infos[:500]:
            mode = (info.external_attr >> 16) & 0xFFFF
            name = clean_member_name(info.filename, secrets)
            members.append({
                "member": name or "[unsafe-name-redacted]",
                "bytes": info.file_size,
                "type": "symlink" if stat.S_ISLNK(mode) else "file",
            })
        results.append({"archive": str(path), "member_count": len(all_infos),
                        "members_shown": len(members), "truncated": len(all_infos) > 500,
                        "members": members})
    print(json.dumps({"archives": results}, separators=(",", ":")))
    return 0


def command_archive_extract(root: pathlib.Path, args: argparse.Namespace,
                            secrets: Iterable[str]) -> int:
    if not args.member and not args.member_regex:
        raise EvidenceError("select at least one exact member or member regex")
    regex = re.compile(args.member_regex) if args.member_regex else None
    extracted = []
    output_dir = output_path(args.out_dir, root)
    ensure_private_dir(output_dir)
    for raw_path in args.archive:
        path = resolve_input_path(raw_path, root)
        if not stat.S_ISREG(path.lstat().st_mode) or path.suffix.lower() != ".zip":
            raise EvidenceError("archive input must be a ZIP file under the evidence root")
        try:
            payload = read_evidence_file(path, max_bytes=MAX_ARCHIVE_BYTES)
            with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
                infos = [info for info in archive.infolist() if not info.is_dir()]
                safe_names = {clean_member_name(info.filename, secrets): info for info in infos}
                selected: set[str] = set(args.member)
                missing = selected - {name for name in safe_names if name is not None}
                if missing:
                    raise EvidenceError("one or more exact archive members were not found")
                if regex:
                    selected.update(name for name in safe_names if name and regex.search(name))
                if len(selected) > 50:
                    raise EvidenceError("selected archive member count exceeds the limit of 50")
                if sum(safe_names[name].file_size for name in selected if name in safe_names) > MAX_TOTAL_MEMBER_BYTES:
                    raise EvidenceError("selected archive members exceed the total size limit")
                for name in sorted(selected):
                    info = safe_names.get(name)
                    if info is None:
                        raise EvidenceError("selected archive member has an unsafe name")
                    mode = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_ISLNK(mode):
                        raise EvidenceError("refusing to extract a symlink archive member")
                    if info.file_size > MAX_MEMBER_BYTES:
                        raise EvidenceError("selected archive member exceeds the size limit")
                    raw = archive.read(info)
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        raise EvidenceError("selected archive member is not UTF-8 text") from None
                    cleaned = sanitize_text(text, secrets)
                    relative = pathlib.PurePosixPath(name)
                    destination = output_path(output_dir.joinpath(*relative.parts), root)
                    ensure_private_dir(destination.parent)
                    private_write(destination, cleaned.encode("utf-8"))
                    extracted.append({"archive": str(path), "member": name, "file": str(destination), "bytes": len(cleaned.encode("utf-8"))})
        except EvidenceError:
            raise
        except (OSError, zipfile.BadZipFile, RuntimeError):
            raise EvidenceError("archive member extraction failed") from None
    print(json.dumps({"extracted": extracted}, separators=(",", ":")))
    return 0


def iter_search_files(paths: list[pathlib.Path], root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for raw in paths:
        path = resolve_input_path(raw, root)
        info = path.lstat()
        if stat.S_ISREG(info.st_mode):
            if path.suffix.lower() != ".zip":
                files.append(path)
        elif stat.S_ISDIR(info.st_mode):
            for child in path.rglob("*"):
                child_path = resolve_input_path(child, root)
                if stat.S_ISREG(child_path.lstat().st_mode) and child_path.suffix.lower() != ".zip":
                    files.append(child_path)
                    if len(files) > 2000:
                        raise EvidenceError("search input expanded beyond the file limit")
        else:
            raise EvidenceError("search input contains an unsupported filesystem entry")
    return sorted(set(files))


def command_search(root: pathlib.Path, args: argparse.Namespace,
                   secrets: Iterable[str]) -> int:
    files = iter_search_files(args.path, root)
    if args.pattern is not None:
        try:
            pattern = re.compile(args.pattern, re.IGNORECASE if args.ignore_case else 0)
        except re.error:
            raise EvidenceError("search regular expression is invalid") from None
    else:
        pattern = re.compile(re.escape(args.term), re.IGNORECASE if args.ignore_case else 0)
    context = max(0, min(args.context, 10))
    max_matches = max(1, min(args.max_matches, 100))
    hits = []
    for path in files:
        try:
            raw = read_evidence_file(path, max_bytes=MAX_TOTAL_MEMBER_BYTES)
            lines = raw.decode("utf-8", errors="replace").splitlines()
        except EvidenceError as error:
            if str(error) == "evidence input exceeds the supported size limit":
                continue
            raise
        except OSError:
            continue
        matched_indexes = [index for index, line in enumerate(lines) if pattern.search(line)]
        for index in matched_indexes:
            low = max(0, index - context)
            high = min(len(lines), index + context + 1)
            excerpt = [
                {"line": line_index + 1,
                 "text": bounded_line(lines[line_index], args.line_limit, secrets)}
                for line_index in range(low, high)
            ]
            hits.append({"file": str(path), "match_line": index + 1, "context": excerpt})
            if len(hits) >= max_matches:
                break
        if len(hits) >= max_matches:
            break
    result = {"files_searched": len(files), "match_count": len(hits), "matches": hits}
    max_output = args.max_output_chars
    encoded = json.dumps(result, separators=(",", ":"))
    while len(encoded) > max_output and hits:
        hits.pop()
        result["match_count"] = len(hits)
        result["output_truncated"] = True
        encoded = json.dumps(result, separators=(",", ":"))
    print(encoded)
    return 0


def provenance_log_values(paths: list[pathlib.Path], root: pathlib.Path,
                          secrets: Iterable[str]) -> dict[str, list[str]]:
    keys = {"source_head_sha", "workflow_sha", "event", "pr_merge_commit_second_parent"}
    found: dict[str, list[str]] = {key: [] for key in keys}
    for raw in paths:
        path = resolve_input_path(raw, root)
        if not stat.S_ISREG(path.lstat().st_mode) or path.suffix.lower() == ".zip":
            continue
        try:
            text = read_evidence_file(path, max_bytes=MAX_MEMBER_BYTES).decode(
                "utf-8", errors="replace")
        except EvidenceError as error:
            if str(error) == "evidence input exceeds the supported size limit":
                continue
            raise
        except OSError:
            continue
        text = sanitize_text(text, secrets)
        for line in text.splitlines():
            line = line.strip()
            line = GITHUB_LOG_TIMESTAMP_PREFIX_RE.sub("", line, count=1)
            for key in keys:
                match = re.fullmatch(rf"{re.escape(key)}=([^\s]+)", line)
                if match and "REDACTED" not in match.group(1):
                    value = match.group(1)
                    if key == "event" and value in {"START", "END"}:
                        continue
                    if key in {"source_head_sha", "workflow_sha", "pr_merge_commit_second_parent"} and not SHA_RE.fullmatch(value):
                        continue
                    if key == "event" and not re.fullmatch(r"[A-Za-z0-9_-]+", value):
                        continue
                    if value not in found[key]:
                        found[key].append(value)
    return found


def workflow_assertion(repo: pathlib.Path) -> dict[str, Any]:
    path = repo / ".github/workflows/ci.yml"
    result: dict[str, Any] = {"file": str(path), "present": path.is_file(), "head2_assertion_lines": []}
    if not path.is_file():
        return result
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return result
    needles = ("git rev-parse HEAD^2", 'test "$merge_parent" = "$SOURCE_HEAD_SHA"',
               'test "$(git rev-parse HEAD^2)" = "$LM_CI_SOURCE_HEAD_SHA"')
    result["head2_assertion_lines"] = [
        index for index, line in enumerate(lines, 1) if any(needle in line for needle in needles)
    ]
    result["head2_assertion_present"] = bool(result["head2_assertion_lines"])
    return result


def command_provenance(api: GitHubAPI, repo: pathlib.Path, root: pathlib.Path,
                       args: argparse.Namespace) -> int:
    run = api.get_json(f"/actions/runs/{args.run_id}")
    jobs = get_jobs(api, args.run_id)
    run_pr = next((item for item in run.get("pull_requests") or []
                   if item.get("number") == args.pr), None)
    pr_head_ref = ((run_pr or {}).get("head") or {}).get("ref")
    pr_base_ref = ((run_pr or {}).get("base") or {}).get("ref")
    run_pr_head = ((run_pr or {}).get("head") or {}).get("sha")
    run_pr_base = ((run_pr or {}).get("base") or {}).get("sha")
    log_values = provenance_log_values(args.log or [], root, api.secrets)
    source_expected = args.sha or run_pr_head
    logged_source = log_values["source_head_sha"]
    logged_workflow = log_values["workflow_sha"]
    logged_second_parent = log_values["pr_merge_commit_second_parent"]
    run_source = run.get("head_sha")
    historical_merge_sha = logged_workflow[0] if len(logged_workflow) == 1 else None
    historical_merge_parents: list[str] = []
    historical_merge_commit_matches = None
    if historical_merge_sha is not None:
        try:
            commit = api.get_json(f"/commits/{historical_merge_sha}")
        except EvidenceError:
            pass
        else:
            historical_merge_commit_matches = (
                str(commit.get("sha", "")).lower() == historical_merge_sha.lower())
            historical_merge_parents = [
                str(parent.get("sha")) for parent in commit.get("parents") or []
                if isinstance(parent, dict) and SHA_RE.fullmatch(str(parent.get("sha", "")))
            ]
    provenance_steps = []
    for job in jobs:
        for step in job.get("steps") or []:
            name = step.get("name") or ""
            lowered_name = name.lower()
            if "source-head" in lowered_name or "candidate provenance" in lowered_name:
                provenance_steps.append({
                    "job_id": job.get("id"), "job_name": job.get("name"),
                    "step_name": name, "status": step.get("status"),
                    "conclusion": step.get("conclusion"),
                })
    report = {
        "repository": (run.get("repository") or {}).get("full_name"),
        "run": {
            "run_id": run.get("id"), "run_number": run.get("run_number"),
            "run_attempt": run.get("run_attempt"), "event": run.get("event"),
            "status": run.get("status"), "conclusion": run.get("conclusion"),
            "head_branch": run.get("head_branch"), "head_sha": run_source,
            "created_at": run.get("created_at"),
        },
        "pr": {
            "number": args.pr, "recorded_in_run": run_pr is not None,
            "head_ref": pr_head_ref, "head_sha": run_pr_head,
            "base_ref": pr_base_ref, "base_sha": run_pr_base,
        },
        "run_pull_request_refs": {
            "head_sha": run_pr_head, "base_sha": run_pr_base,
        },
        "expected_source_sha": source_expected,
        "run_head_sha_matches_expected_source": bool(
            source_expected and run_source == source_expected),
        "recorded_pr_head_matches_expected_source": bool(
            source_expected and run_pr_head == source_expected),
        "workflow_provenance_step_status": provenance_steps,
        "logged_provenance": {
            "source_head_sha": logged_source,
            "workflow_sha": logged_workflow,
            "event": log_values["event"],
            "pr_merge_commit_second_parent": logged_second_parent,
        },
        "historical_workflow_sha": historical_merge_sha,
        "historical_workflow_commit_matches": historical_merge_commit_matches,
        "historical_workflow_commit_parents": historical_merge_parents,
        "historical_merge_second_parent_matches_source": (
            None if historical_merge_commit_matches is None else bool(
                historical_merge_commit_matches
                and len(historical_merge_parents) >= 2
                and source_expected is not None
                and historical_merge_parents[1] == source_expected)),
        "logged_second_parent_matches_expected_source": (
            logged_second_parent[0] == source_expected
            if len(logged_second_parent) == 1 and source_expected else None
        ),
        "logged_workflow_sha_matches_historical_commit": (
            historical_merge_commit_matches if historical_merge_sha else None
        ),
        "local_workflow_definition": workflow_assertion(repo),
        "logs_inspected": len(args.log or []),
    }
    fully_logged = (
        run.get("event") == "pull_request"
        and source_expected is not None
        and run_source == source_expected
        and run_pr_head == source_expected
        and len(logged_source) == 1 and logged_source[0] == source_expected
        and len(logged_second_parent) == 1 and logged_second_parent[0] == source_expected
        and len(logged_workflow) == 1 and bool(SHA_RE.fullmatch(logged_workflow[0]))
        and historical_merge_commit_matches is True
        and len(historical_merge_parents) >= 2
        and historical_merge_parents[1] == source_expected
        and len(log_values["event"]) == 1 and log_values["event"][0] == "pull_request"
    )
    report["logged_provenance_exact"] = fully_logged
    print(json.dumps(report, separators=(",", ":")))
    return 0


def add_common_options(parser: argparse.ArgumentParser, *, child: bool = False) -> None:
    default = argparse.SUPPRESS if child else None
    parser.add_argument("--repo", type=pathlib.Path, default=default,
                        help="repository root (default: parent of this script)")
    parser.add_argument("--secrets-file", type=pathlib.Path, default=default,
                        help="explicit absolute secrets.env path (required for online commands)")
    parser.add_argument("--evidence-root", type=pathlib.Path, default=default,
                        help="private output root (default: approved owner-private XDG state directory)")
    parser.add_argument("--allow-outside", action="store_true", default=default,
                        help="allow an explicitly selected evidence root outside the approved /tmp tree")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only GitHub Actions run evidence collection; never dispatches or reruns workflows.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    add_common_options(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    runs = sub.add_parser("runs", help="list/filter workflow runs")
    add_common_options(runs, child=True)
    runs.add_argument("--pr", type=int, help="filter to a PR number")
    runs.add_argument("--sha", type=validate_sha, help="filter to an exact run head SHA")
    runs.add_argument("--workflow", help="workflow filename/path or numeric workflow ID")
    runs.add_argument("--event", help="filter to an Actions event, e.g. pull_request")
    runs.add_argument("--status", type=validate_status, help="filter by run status")
    runs.add_argument("--limit", type=int, default=100, help="maximum matching runs (1..1000)")

    inspect = sub.add_parser("inspect", help="inspect run and job metadata")
    add_common_options(inspect, child=True)
    inspect.add_argument("--run-id", required=True, type=lambda v: validate_id(v, "run ID"))
    inspect.add_argument("--save", action="store_true", help="save a compact private metadata snapshot")

    wait = sub.add_parser("wait", help="poll an existing run; never starts or restarts one")
    add_common_options(wait, child=True)
    wait.add_argument("--run-id", required=True, type=lambda v: validate_id(v, "run ID"))
    wait.add_argument("--interval", type=int, default=30, help="poll interval seconds (5..300)")
    wait.add_argument("--timeout", type=int, default=3600, help="maximum wait seconds (0..5400)")

    logs = sub.add_parser("logs", help="download selected job logs as redacted private archives")
    add_common_options(logs, child=True)
    logs.add_argument("--run-id", required=True, type=lambda v: validate_id(v, "run ID"))
    logs.add_argument("--job-id", required=True, action="append", type=lambda v: validate_id(v, "job ID"))

    artifacts = sub.add_parser("artifacts", help="list artifact metadata for one run")
    add_common_options(artifacts, child=True)
    artifacts.add_argument("--run-id", required=True, type=lambda v: validate_id(v, "run ID"))

    artifact = sub.add_parser("artifact-download", help="download only named artifact(s), sanitized")
    add_common_options(artifact, child=True)
    artifact.add_argument("--run-id", required=True, type=lambda v: validate_id(v, "run ID"))
    artifact.add_argument("--name", required=True, action="append", help="exact artifact name")
    artifact.add_argument("--artifact-id", type=lambda v: validate_id(v, "artifact ID"),
                          help="disambiguate duplicate names")

    archive_list = sub.add_parser("archive-list", help="list members of sanitized ZIP archives")
    add_common_options(archive_list, child=True)
    archive_list.add_argument("--archive", required=True, action="append", type=pathlib.Path)

    extract = sub.add_parser("archive-extract", help="extract only selected UTF-8 text members")
    add_common_options(extract, child=True)
    extract.add_argument("--archive", required=True, action="append", type=pathlib.Path)
    extract.add_argument("--member", action="append", default=[], help="exact member name; repeatable")
    extract.add_argument("--member-regex", help="select member names by regular expression")
    extract.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("selected"))

    search = sub.add_parser("search", help="search selected extracted text with bounded context")
    add_common_options(search, child=True)
    search.add_argument("--path", required=True, action="append", type=pathlib.Path,
                        help="private evidence file or directory; repeatable")
    choice = search.add_mutually_exclusive_group(required=True)
    choice.add_argument("--pattern", help="regular expression")
    choice.add_argument("--term", help="literal search term")
    search.add_argument("--ignore-case", action="store_true")
    search.add_argument("--context", type=int, default=3, help="context lines before/after (0..10)")
    search.add_argument("--max-matches", type=int, default=40, help="maximum emitted matches (1..100)")
    search.add_argument("--line-limit", type=int, default=1200,
                        help="maximum characters per emitted log line (100..4000)")
    search.add_argument("--max-output-chars", type=int, default=120000,
                        help="maximum total JSON output characters (1000..500000)")

    provenance = sub.add_parser(
        "provenance", help="compare recorded run PR refs, historical merge parents, and selected logs")
    add_common_options(provenance, child=True)
    provenance.add_argument("--run-id", required=True, type=lambda v: validate_id(v, "run ID"))
    provenance.add_argument("--pr", required=True, type=int)
    provenance.add_argument("--sha", type=validate_sha, help="expected source-head SHA")
    provenance.add_argument("--log", action="append", type=pathlib.Path, default=[],
                            help="selected extracted sanitized log file; repeatable")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "limit", 1) < 1 or getattr(args, "limit", 1) > 1000:
        parser.error("--limit must be between 1 and 1000")
    if getattr(args, "pr", None) is not None and args.pr < 1:
        parser.error("--pr must be positive")
    if getattr(args, "context", 0) < 0 or getattr(args, "context", 0) > 10:
        parser.error("--context must be between 0 and 10")
    if getattr(args, "max_matches", 1) < 1 or getattr(args, "max_matches", 1) > 100:
        parser.error("--max-matches must be between 1 and 100")
    if getattr(args, "line_limit", 100) < 100 or getattr(args, "line_limit", 100) > 4000:
        parser.error("--line-limit must be between 100 and 4000")
    if getattr(args, "max_output_chars", 1000) < 1000 or getattr(args, "max_output_chars", 1000) > 500000:
        parser.error("--max-output-chars must be between 1000 and 500000")
    if getattr(args, "interval", 5) < 5 or getattr(args, "interval", 5) > 300:
        parser.error("--interval must be between 5 and 300 seconds")
    if getattr(args, "timeout", 0) < 0 or getattr(args, "timeout", 0) > 5400:
        parser.error("--timeout must be between 0 and 5400 seconds")
    repo_arg = getattr(args, "repo", None) or DEFAULT_REPO
    repo = validate_repo(repo_arg)
    evidence_arg = getattr(args, "evidence_root", None) or DEFAULT_EVIDENCE_ROOT
    allow_outside = bool(getattr(args, "allow_outside", False))
    evidence_root = prepare_evidence_root(evidence_arg, allow_outside)

    command = args.command
    if command in {"archive-list", "archive-extract", "search"}:
        if command == "archive-list":
            return command_archive_list(evidence_root, args, ())
        if command == "archive-extract":
            return command_archive_extract(evidence_root, args, ())
        return command_search(evidence_root, args, ())

    explicit_secret = getattr(args, "secrets_file", None)
    secret_file = resolve_secret_file(explicit_secret)
    try:
        token = parse_gh_token(secret_file)
    except EvidenceError:
        raise
    print(json.dumps({
        "credential_metadata": {
            "secret_file": str(secret_file),
            "secret_file_present": True,
            "GH_TOKEN_assignment_status": "present",
        }
    }, separators=(",", ":")))
    api = GitHubAPI("ethan-freestone/little-mester", token, (token,))
    if command == "runs":
        return list_runs(api, args)
    if command == "inspect":
        return command_inspect(api, evidence_root, args)
    if command == "wait":
        return command_wait(api, args)
    if command == "logs":
        return command_logs(api, evidence_root, args)
    if command == "artifacts":
        return command_artifacts(api, args)
    if command == "artifact-download":
        return command_artifact_download(api, evidence_root, args)
    if command == "provenance":
        return command_provenance(api, repo, evidence_root, args)
    raise EvidenceError("unknown command")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvidenceError as error:
        print(f"Error: {sanitize_text(str(error))}", file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:
        print("Interrupted; no workflow was modified.", file=sys.stderr)
        raise SystemExit(130)
    except Exception:  # noqa: BLE001 - never expose signed URLs or exception payloads
        # Do not print exception objects or tracebacks: they can contain signed URLs.
        print("Error: operation failed (details suppressed).", file=sys.stderr)
        raise SystemExit(2)
