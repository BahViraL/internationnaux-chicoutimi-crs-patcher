"""Unified-diff parsing and forbidden-path checks for candidate patches.

The default protected-path list here is **local, conservative policy**. It is
not authoritative. CRC-Evaluate applies each benchmark's own
``patch_exclude_list``. That list can be passed in through
``benchmark_excludes``, or through the ``TEAM_PATCHER_EXCLUDE_FILE``
environment variable (one glob per line), once a runtime source for it is
confirmed. No such source was found in this repository.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Optional

from .audit_logger import atomic_write_json, sha256_bytes, utc_now

SCHEMA_VERSION = 1
MAX_PATCH_BYTES = 1024 * 1024

# Globs matched against the repository-relative path and against its basename.
DEFAULT_PROTECTED_GLOBS: tuple[str, ...] = (
    # Evaluation metadata and ground truth
    ".aixcc/*", "*/.aixcc/*", ".git/*", "*/.git/*", ".github/*",
    "*.blob", "*.log",
    # Build contract
    "build.sh", "test.sh", "*/build.sh", "*/test.sh", "Dockerfile", "Dockerfile.*",
    "project.yaml", "CMakeLists.txt", "Makefile", "Makefile.am", "Makefile.in", "GNUmakefile",
    "configure", "configure.ac", "configure.in", "meson.build", "meson_options.txt",
    "*.cmake", "*.mk", "BUILD", "BUILD.bazel", "WORKSPACE", "*.bzl",
    # Fuzzing harnesses
    "*fuzzer*", "*_fuzz.*", "fuzz_*", "*/fuzz/*", "fuzz/*", "*/fuzzing/*", "fuzzing/*",
    "*/fuzzers/*", "fuzzers/*", "*.options", "*.dict",
    # Tests and invariant checks
    "test/*", "tests/*", "*/test/*", "*/tests/*", "testing/*", "*/testing/*", "*_test.*",
    "*_unittest.*", "test_*",
    # Documentation
    "*.md", "*.rst", "doc/*", "docs/*", "*/doc/*", "*/docs/*", "README*", "ChangeLog*",
    "CHANGELOG*", "NEWS*", "LICENSE*", "COPYING*", "*.1", "*.3",
)
DEFAULT_ALLOWED_SUFFIXES: frozenset[str] = frozenset(
    {".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".inc", ".ipp", ".tcc"}
)

_DIFF_GIT_RE = re.compile(r"^diff --git (?P<a>\S+) (?P<b>\S+)$")
_HUNK_RE = re.compile(r"^@@ -(?P<os>\d+)(?:,(?P<ol>\d+))? \+(?P<ns>\d+)(?:,(?P<nl>\d+))? @@")


@dataclass
class FileChange:
    old_path: Optional[str]
    new_path: Optional[str]
    is_new: bool = False
    is_deleted: bool = False
    is_rename: bool = False
    is_binary: bool = False
    mode_change: Optional[str] = None
    hunks: int = 0

    def paths(self) -> list[str]:
        return sorted({p for p in (self.old_path, self.new_path) if p})


@dataclass
class ParsedDiff:
    files: list[FileChange] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors and bool(self.files)


@dataclass
class PathPolicy:
    protected_globs: tuple[str, ...] = DEFAULT_PROTECTED_GLOBS
    allowed_suffixes: Optional[frozenset[str]] = DEFAULT_ALLOWED_SUFFIXES
    allow_new_files: bool = True
    allow_deletions: bool = False
    allow_renames: bool = False
    allow_mode_changes: bool = False

    @classmethod
    def default(cls) -> "PathPolicy":
        return cls()


@dataclass
class PathVerdict:
    schema_version: int
    accepted: bool
    reasons: list[str]
    files: list[dict[str, Any]]
    patch_sha256: Optional[str]
    policy: dict[str, Any]
    benchmark_excludes: list[str]
    checked_at: str = field(default_factory=utc_now)
    note: str = ("Local forbidden-path policy only; the benchmark patch_exclude_list applied by "
                 "CRC-Evaluate is authoritative.")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_prefix(raw: str, prefix: str) -> tuple[Optional[str], Optional[str]]:
    """Strip the ``a/`` or ``b/`` prefix. Returns ``(path, error)``; ``/dev/null`` gives ``(None, None)``."""
    raw = raw.split("\t", 1)[0].rstrip()
    if raw == "/dev/null":
        return None, None
    if raw.startswith('"'):
        return None, f"quoted path is not supported: {raw}"
    if not raw.startswith(prefix):
        return None, f"path {raw!r} lacks the expected {prefix!r} prefix (-p1 layout required)"
    return raw[len(prefix):], None


def parse_unified_diff(text: str) -> ParsedDiff:
    """Parse a git-style or plain unified diff and check its structure.

    Each file section must have ``---``/``+++`` headers, or be a git-only
    rename/mode/binary section, and every hunk's line counts must match its
    header.
    """
    parsed = ParsedDiff()
    if not text or not text.strip():
        parsed.errors.append("empty diff")
        return parsed
    if "\x00" in text:
        parsed.errors.append("diff contains NUL bytes")
        return parsed

    lines = text.splitlines()
    i = 0
    current: Optional[FileChange] = None
    saw_git_header = False

    def finish(change: Optional[FileChange]) -> None:
        if change is None:
            return
        if change.hunks == 0 and not (change.is_binary or change.is_rename or change.mode_change
                                      or change.is_deleted or change.is_new):
            parsed.errors.append(f"file section for {change.new_path or change.old_path} has no hunks")
        parsed.files.append(change)

    while i < len(lines):
        line = lines[i]
        m = _DIFF_GIT_RE.match(line)
        if m:
            finish(current)
            saw_git_header = True
            old, err_a = _strip_prefix(m.group("a"), "a/")
            new, err_b = _strip_prefix(m.group("b"), "b/")
            for err in (err_a, err_b):
                if err:
                    parsed.errors.append(err)
            current = FileChange(old_path=old, new_path=new)
            i += 1
            continue
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            if current is None or current.hunks > 0 or not saw_git_header:
                finish(current)
                current = FileChange(old_path=None, new_path=None)
            old, err_a = _strip_prefix(line[4:], "a/")
            new, err_b = _strip_prefix(lines[i + 1][4:], "b/")
            for err in (err_a, err_b):
                if err:
                    parsed.errors.append(err)
            if old is None and new is None and not (err_a or err_b):
                parsed.errors.append("both sides of a file header are /dev/null")
            current.old_path = old if line[4:].split("\t", 1)[0].strip() != "/dev/null" else None
            current.new_path = new if lines[i + 1][4:].split("\t", 1)[0].strip() != "/dev/null" else None
            current.is_new = current.is_new or current.old_path is None
            current.is_deleted = current.is_deleted or current.new_path is None
            i += 2
            continue
        if current is not None:
            if line.startswith("new file mode"):
                current.is_new = True
                if line.split()[-1] == "120000":
                    current.mode_change = "symlink"
            elif line.startswith("deleted file mode"):
                current.is_deleted = True
            elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
                current.is_rename = True
            elif line.startswith(("old mode ", "new mode ")):
                current.mode_change = line.split()[-1]
            elif line.startswith("GIT binary patch") or (line.startswith("Binary files ") and line.endswith(" differ")):
                current.is_binary = True
            elif line.startswith("@@"):
                hm = _HUNK_RE.match(line)
                if not hm:
                    parsed.errors.append(f"malformed hunk header: {line[:80]}")
                    i += 1
                    continue
                old_left = int(hm.group("ol")) if hm.group("ol") is not None else 1
                new_left = int(hm.group("nl")) if hm.group("nl") is not None else 1
                current.hunks += 1
                i += 1
                while i < len(lines) and (old_left > 0 or new_left > 0):
                    body = lines[i]
                    if body.startswith("\\"):
                        i += 1
                        continue
                    tag = body[:1]
                    if tag == " " or body == "":
                        old_left -= 1
                        new_left -= 1
                    elif tag == "-":
                        old_left -= 1
                    elif tag == "+":
                        new_left -= 1
                    else:
                        break
                    i += 1
                while i < len(lines) and lines[i].startswith("\\"):
                    i += 1
                if old_left != 0 or new_left != 0:
                    parsed.errors.append(
                        f"hunk line counts do not match header in {current.new_path or current.old_path}")
                continue
        elif line.strip() and not parsed.files:
            # Leading text before the first file header (a commit message, say) is tolerated.
            pass
        i += 1
    finish(current)
    if not parsed.files and not parsed.errors:
        parsed.errors.append("no file headers found")
    return parsed


def _unsafe_reason(path: str) -> Optional[str]:
    if not path:
        return "empty path"
    if "\\" in path or "\x00" in path:
        return f"path contains backslash or NUL: {path!r}"
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        return f"absolute path: {path!r}"
    parts = PurePosixPath(path).parts
    if any(p == ".." for p in parts):
        return f"path traversal: {path!r}"
    if any(p in ("", ".") for p in path.split("/")):
        return f"non-normalized path: {path!r}"
    return None


def _outside_repo_reason(path: str, repo_root: Path) -> Optional[str]:
    root = repo_root.resolve()
    target = (root / path)
    try:
        resolved = target.resolve()
    except OSError as exc:
        return f"cannot resolve {path!r}: {exc}"
    if resolved != root and root not in resolved.parents:
        return f"path resolves outside the repository: {path!r}"
    # Refuse to write through a symlinked parent directory, even one inside the repo.
    cur = root
    for part in PurePosixPath(path).parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            return f"path traverses a symlink: {path!r}"
    return None


def matches_any(path: str, globs: Iterable[str]) -> Optional[str]:
    base = PurePosixPath(path).name
    for glob in globs:
        if fnmatch.fnmatchcase(path, glob) or fnmatch.fnmatchcase(base, glob):
            return glob
    return None


def load_benchmark_excludes(env_var: str = "TEAM_PATCHER_EXCLUDE_FILE") -> list[str]:
    """Read extra exclusion globs from the file named in ``env_var``, if it is set."""
    path = os.environ.get(env_var)
    if not path:
        return []
    out = []
    for raw in Path(path).read_text().splitlines():
        entry = raw.strip()
        if entry and not entry.startswith("#"):
            out.append(entry.rstrip("*").rstrip("/") + "/*" if entry.endswith("/**") else entry)
    return out


def check_patch(
    text: str,
    *,
    repo_root: Optional[Path] = None,
    policy: Optional[PathPolicy] = None,
    benchmark_excludes: Iterable[str] = (),
) -> PathVerdict:
    """Check a diff's structure and changed paths. Anything suspicious is rejected."""
    policy = policy or PathPolicy.default()
    excludes = [e for e in benchmark_excludes if e]
    reasons: list[str] = []
    raw = text.encode("utf-8", errors="surrogateescape") if text else b""
    if len(raw) > MAX_PATCH_BYTES:
        reasons.append(f"patch exceeds {MAX_PATCH_BYTES} bytes")
    parsed = parse_unified_diff(text)
    reasons.extend(parsed.errors)

    # Defense in depth: a miscounted hunk could hide a file header inside its
    # body. Every header-shaped line anywhere in the text must name a path the
    # parser already accounted for.
    known = {p for c in parsed.files for p in c.paths()}
    for line in (text or "").splitlines():
        for prefix, strip in (("+++ b/", 6), ("--- a/", 6)):
            if line.startswith(prefix):
                candidate = line[strip:].split("\t", 1)[0].rstrip()
                if candidate not in known:
                    reasons.append(f"header-like line for unaccounted path {candidate!r}")
        m = _DIFF_GIT_RE.match(line)
        if m:
            for side, pfx in ((m.group("a"), "a/"), (m.group("b"), "b/")):
                if side.startswith(pfx) and side[len(pfx):] not in known:
                    reasons.append(f"git header for unaccounted path {side[len(pfx):]!r}")

    for change in parsed.files:
        label = change.new_path or change.old_path or "?"
        if change.is_binary:
            reasons.append(f"binary change: {label}")
        if change.mode_change and not policy.allow_mode_changes:
            reasons.append(f"mode change ({change.mode_change}): {label}")
        if change.is_deleted and not policy.allow_deletions:
            reasons.append(f"file deletion: {label}")
        if change.is_rename and not policy.allow_renames:
            reasons.append(f"rename/copy: {label}")
        if change.is_new and not policy.allow_new_files:
            reasons.append(f"new file: {label}")
        for path in change.paths():
            unsafe = _unsafe_reason(path)
            if unsafe:
                reasons.append(unsafe)
                continue
            if repo_root is not None:
                outside = _outside_repo_reason(path, Path(repo_root))
                if outside:
                    reasons.append(outside)
            hit = matches_any(path, excludes)
            if hit:
                reasons.append(f"benchmark-excluded path {path!r} (matches {hit!r})")
            hit = matches_any(path, policy.protected_globs)
            if hit:
                reasons.append(f"protected path {path!r} (matches {hit!r})")
            if policy.allowed_suffixes is not None:
                if PurePosixPath(path).suffix.lower() not in policy.allowed_suffixes:
                    reasons.append(f"non C/C++ source path {path!r}")

    return PathVerdict(
        schema_version=SCHEMA_VERSION,
        accepted=not reasons,
        reasons=sorted(set(reasons)) if reasons else ["all changed paths allowed by local policy"],
        files=[{**asdict(c), "paths": c.paths()} for c in parsed.files],
        patch_sha256=sha256_bytes(raw) if raw else None,
        policy={
            "protected_globs": list(policy.protected_globs),
            "allowed_suffixes": sorted(policy.allowed_suffixes) if policy.allowed_suffixes else None,
            "allow_new_files": policy.allow_new_files,
            "allow_deletions": policy.allow_deletions,
            "allow_renames": policy.allow_renames,
            "allow_mode_changes": policy.allow_mode_changes,
        },
        benchmark_excludes=excludes,
    )


def write_verdict(verdict: PathVerdict, path: Path) -> Path:
    return atomic_write_json(path, verdict.to_dict())
