"""Artifact I/O and audit helpers for the team CRS.

The same file ships in ``crs/team-finder/agents/`` and ``crs/team-patcher/agents/``
because each CRS is built from its own Docker context. ``tests/test_shared_copies.py``
fails if the two copies diverge.

Every path is supplied by the caller and derived from the run's work dir. No
function here picks an absolute host path on its own.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

REDACTED = "[REDACTED]"

# Key names whose values are always redacted. Matching is anchored at the end
# of the key, so fields such as ``error_token`` or ``input_tokens`` are kept.
_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|[_\-.])(?:api[_\-]?key|secret|password|passwd|access[_\-]?token|"
    r"auth[_\-]?token|oauth[_\-]?token|bearer|authorization|credentials?|"
    r"private[_\-]?key|cookie)$"
)
_EXACT_SECRET_KEYS = {"token", "key", "apikey"}

# Value shapes that look like credentials, whatever key they are stored under.
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}"),
    re.compile(
        r"(?i)\b((?:api[_\-]?key|secret|password|passwd|access[_\-]?token|auth[_\-]?token)"
        r"\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
    ),
)

# Environment variables whose *values* are redacted wherever they appear.
_SECRET_ENV_RE = re.compile(r"(?i)(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)")
_MIN_ENV_SECRET_LEN = 8


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string with a ``Z`` suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ensure_dir(path: Path) -> Path:
    """Create ``path`` and its parents if missing. Safe to call more than once."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    return path


def ensure_dirs(root: Path, names: Iterable[str]) -> dict[str, Path]:
    """Create ``root/<name>`` for each name and return ``{name: path}``."""
    root = ensure_dir(Path(root))
    created: dict[str, Path] = {}
    for name in names:
        if not name or Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError(f"refusing non-relative layout entry: {name!r}")
        created[name] = ensure_dir(root / name)
    return created


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    """SHA-256 hex digest of the file's contents, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> Path:
    """Write ``data`` to ``path`` atomically.

    The data goes to a hidden temp file in the same directory, is flushed and
    fsynced, and then renamed into place with ``os.replace``. Readers see either
    the old file or the complete new one, never a partial write.
    """
    path = Path(path)
    ensure_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def atomic_write_json(path: Path, obj: Any, *, redact: bool = True) -> Path:
    """Serialize ``obj`` as sorted, indented JSON and write it atomically."""
    payload = redact_secrets(obj) if redact else obj
    text = json.dumps(payload, sort_keys=True, indent=2, default=_json_default) + "\n"
    return atomic_write_bytes(path, text.encode("utf-8"))


def atomic_copy(src: Path, dst: Path) -> Path:
    """Copy ``src`` to ``dst`` atomically and check the copy's SHA-256."""
    data = Path(src).read_bytes()
    atomic_write_bytes(dst, data)
    if sha256_file(dst) != sha256_bytes(data):
        raise OSError(f"hash mismatch after copying {src} -> {dst}")
    return Path(dst)


def publish_final(src: Path, official_dir: Path, name: str) -> Path:
    """Publish one validated file into an evaluator-facing directory.

    Official directories are watched by libCRS ``register-submit-dir``: every
    non-dotfile that is created, modified or moved in is MD5-hashed and
    submitted. So this function:

    * refuses dotfile or path-like names, empty sources and existing targets,
      and never creates a temporary or hidden file in ``official_dir``;
    * opens the target with ``O_CREAT | O_EXCL`` (a normal file name) and writes
      the whole payload, then fsyncs. The watcher skips zero-size files, so the
      create event is ignored and the file is enqueued once its bytes are there;
    * re-reads the target and checks its SHA-256 against the source.

    Atomic temp-and-rename writes are used only in private directories.
    """
    if not name or name.startswith(".") or "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"unsafe official file name: {name!r}")
    data = Path(src).read_bytes()
    if not data:
        raise ValueError(f"refusing to publish empty file: {src}")
    official_dir = ensure_dir(Path(official_dir))
    dst = official_dir / name
    fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    if sha256_file(dst) != sha256_bytes(data):
        raise OSError(f"hash mismatch after publishing {src} -> {dst}")
    return dst


def _json_default(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    if hasattr(value, "to_dict"):
        return value.to_dict()
    raise TypeError(f"not JSON serializable: {type(value).__name__}")


def _env_secret_values() -> list[str]:
    values = []
    for name, value in os.environ.items():
        if _SECRET_ENV_RE.search(name) and value and len(value) >= _MIN_ENV_SECRET_LEN:
            values.append(value)
    # Longest first so an overlapping shorter value cannot leave a fragment behind.
    return sorted(set(values), key=len, reverse=True)


def redact_text(text: str) -> str:
    """Replace likely secrets in free text with ``[REDACTED]``."""
    for value in _env_secret_values():
        text = text.replace(value, REDACTED)
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.groups >= 2:
            text = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
        else:
            text = pattern.sub(REDACTED, text)
    return text


def _is_secret_key(key: str) -> bool:
    return key.lower() in _EXACT_SECRET_KEYS or bool(_SECRET_KEY_RE.search(key))


def redact_secrets(obj: Any) -> Any:
    """Return a deep copy of ``obj`` with likely secret values replaced."""
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            skey = str(key)
            if _is_secret_key(skey) and value not in (None, "", [], {}):
                out[skey] = REDACTED
            else:
                out[skey] = redact_secrets(value)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_secrets(v) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, Path):
        return redact_text(str(obj))
    return obj


class AuditLog:
    """Append-only JSONL audit log.

    Each event is one JSON object per line, holding a UTC timestamp, a sequence
    number and caller-supplied fields, with secrets redacted. The file is only
    opened in append mode and is never truncated or rewritten.
    """

    def __init__(self, path: Path, *, component: str) -> None:
        self.path = Path(path)
        self.component = component
        self._lock = threading.Lock()
        self._seq = 0
        ensure_dir(self.path.parent)

    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            record = {
                "ts": utc_now(),
                "seq": self._seq,
                "pid": os.getpid(),
                "component": self.component,
                "kind": kind,
                **fields,
            }
            record = redact_secrets(record)
            line = json.dumps(record, sort_keys=True, default=_json_default)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
            return record
