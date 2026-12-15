"""Team Patcher orchestration: evidence preparation, agent instructions and the patch gate.

Called from ``patcher.py``. The trust boundary is as follows:

* the LLM agent writes candidate ``.diff`` files only to ``<work_dir>/candidate-patches``;
* :class:`PatchGate` is the only code that writes to the official ``patches_dir``,
  and it writes exactly one diff, only after
  :func:`agents.patch_validator.validate_patch` returns ``accepted``.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

from .audit_logger import AuditLog, atomic_write_json, utc_now
from .context_builder import build_context, write_context
from .forbidden_paths import PathPolicy, load_benchmark_excludes
from .patch_validator import (
    LibCRSPatchRunner,
    PatcherLayout,
    PatchRunner,
    PatchVerdict,
    TestPolicy,
    UnconfirmedPatchRunner,
    already_published,
    validate_patch,
)
from .root_cause import analyze

logger = logging.getLogger("team_patcher")

_STABLE_AGE_S = 2.0


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class PatcherConfig:
    """Runtime knobs, read from ``TEAM_PATCHER_*`` environment variables."""

    runner: str = "libcrs"  # "libcrs" | "none"
    replay_base_povs: bool = True
    allow_without_povs: bool = False
    context_enabled: bool = True
    exclude_file: Optional[str] = None
    # "allow_not_available" accepts tests_status passed or not_available (no
    # test script found, recorded as not_available, never as passed).
    # "require_passed" accepts only an executed test script that returned 0.
    test_policy: str = TestPolicy.ALLOW_NOT_AVAILABLE.value

    @classmethod
    def from_env(cls) -> "PatcherConfig":
        return cls(
            runner=os.environ.get("TEAM_PATCHER_RUNNER", "libcrs").strip().lower(),
            replay_base_povs=_env_bool("TEAM_PATCHER_REPLAY_BASE_POVS", True),
            allow_without_povs=_env_bool("TEAM_PATCHER_ALLOW_NO_POV", False),
            context_enabled=_env_bool("TEAM_PATCHER_CONTEXT", True),
            exclude_file=os.environ.get("TEAM_PATCHER_EXCLUDE_FILE") or None,
            test_policy=_test_policy(os.environ.get("TEAM_PATCHER_TEST_POLICY")),
        )


def _test_policy(raw: Optional[str]) -> str:
    """Parse TEAM_PATCHER_TEST_POLICY. Unknown values fall back to the stricter policy."""
    if raw is None or not raw.strip():
        return TestPolicy.ALLOW_NOT_AVAILABLE.value
    try:
        return TestPolicy(raw.strip().lower()).value
    except ValueError:
        logger.warning("unknown TEAM_PATCHER_TEST_POLICY=%r; using require_passed", raw)
        return TestPolicy.REQUIRE_PASSED.value


def resource_root() -> Path:
    env = os.environ.get("TEAM_PATCHER_HOME")
    return Path(env) if env else Path(__file__).resolve().parents[1]


def make_runner(config: PatcherConfig) -> PatchRunner:
    if config.runner == "libcrs":
        return LibCRSPatchRunner()
    return UnconfirmedPatchRunner()


def prepare_evidence(*, layout: PatcherLayout, pov_dir: Path, diffs: Iterable[Path],
                     bug_candidates: Iterable[Path], harness: str, sanitizer: str, source_dir: Path,
                     runner: PatchRunner, config: PatcherConfig, audit: Optional[AuditLog] = None) -> dict:
    """Write rca/rca.json and context/context.md. Failures are recorded, never raised."""
    diffs = list(diffs)
    out: dict = {"rca": None, "context": None, "errors": []}
    try:
        report = analyze(pov_dir=pov_dir, diffs=diffs, bug_candidates=bug_candidates, harness=harness,
                         sanitizer=sanitizer, runner=runner, rca_dir=layout.rca,
                         replay_base=config.replay_base_povs, audit=audit)
        out["rca"] = str(layout.rca / "rca.json")
        if config.context_enabled:
            ctx = build_context(report, source_dir, extra_files=report.delta_files)
            out["context"] = str(write_context(ctx, layout.context))
    except Exception as exc:  # noqa: BLE001 - evidence is advisory
        logger.exception("evidence preparation failed")
        out["errors"].append(repr(exc))
        if audit is not None:
            audit.event("evidence_failed", error=repr(exc))
    return out


def render_agent_addendum(layout: PatcherLayout, evidence: dict, *, harness: str,
                          root: Optional[Path] = None) -> str:
    root = root or resource_root()
    values = {
        "{harness}": harness,
        "{candidate_patch_dir}": str(layout.candidate_patches),
        "{validation_dir}": str(layout.validation),
        "{rca_dir}": str(layout.rca),
        "{rca_json}": evidence.get("rca") or "(not available)",
        "{context_md}": evidence.get("context") or "(not available)",
    }
    parts = []
    for rel in ("rules/patch_constraints.md", "prompts/root_cause.md", "prompts/patch_generation.md",
                "prompts/repair_reflection.md"):
        try:
            text = (root / rel).read_text()
        except OSError as exc:
            logger.warning("team prompt %s unavailable: %s", rel, exc)
            continue
        for key, value in values.items():
            text = text.replace(key, value)
        parts.append(text.strip())
    return "\n\n".join(parts)


class PatchGate:
    """Validates candidate diffs in filename order and publishes the first accepted one."""

    def __init__(self, *, layout: PatcherLayout, pov_dir: Path, patches_dir: Path, harness: str,
                 runner: PatchRunner, config: PatcherConfig, repo_root: Optional[Path] = None,
                 audit: Optional[AuditLog] = None) -> None:
        self.layout = layout
        self.pov_dir = Path(pov_dir)
        self.patches_dir = Path(patches_dir)
        self.harness = harness
        self.runner = runner
        self.config = config
        self.repo_root = repo_root
        self.audit = audit
        self.policy = PathPolicy.default()
        self.benchmark_excludes = load_benchmark_excludes()
        self._seen: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()
        self.verdicts: list[PatchVerdict] = []
        self.published: Optional[Path] = None
        self._official_before = self._official_state()

    def _official_state(self) -> set[str]:
        if not self.patches_dir.is_dir():
            return set()
        return {p.name for p in self.patches_dir.iterdir()}

    def _check_official_dir(self) -> None:
        """Log any file in the official dir that the gate did not write."""
        allowed = set(self._official_before)
        if self.published is not None:
            allowed.add(self.published.name)
        unexpected = sorted(n for n in self._official_state() - allowed if not n.startswith("."))
        if unexpected and self.audit is not None:
            self.audit.event("official_dir_unexpected_files", files=unexpected)

    def pending(self, *, ignore_age: bool = False) -> list[Path]:
        now = time.time()
        out = []
        cdir = self.layout.candidate_patches
        if not cdir.is_dir():
            return out
        for path in sorted(cdir.iterdir(), key=lambda p: p.name):
            if path.name.startswith(".") or path.suffix != ".diff" or path.is_symlink() or not path.is_file():
                continue
            st = path.stat()
            if self._seen.get(path.name) == (st.st_size, st.st_mtime_ns):
                continue
            if st.st_size == 0 or (not ignore_age and now - st.st_mtime < _STABLE_AGE_S):
                continue
            out.append(path)
        return out

    def process_pending(self, *, ignore_age: bool = False, deadline: Optional[float] = None) -> Optional[Path]:
        """Validate pending candidates. Returns the official path once one is published."""
        with self._lock:
            if self.published is not None or already_published(self.layout):
                return self.published
            for path in self.pending(ignore_age=ignore_age):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                st = path.stat()
                verdict = validate_patch(
                    path, pov_dir=self.pov_dir, harness=self.harness, work_dir=self.layout.root,
                    runner=self.runner, patches_dir=self.patches_dir, policy=self.policy,
                    benchmark_excludes=self.benchmark_excludes, repo_root=self.repo_root,
                    allow_without_povs=self.config.allow_without_povs,
                    test_policy=TestPolicy(self.config.test_policy), audit=self.audit,
                )
                self._seen[path.name] = (st.st_size, st.st_mtime_ns)
                self.verdicts.append(verdict)
                logger.info("Patch gate: %s -> %s (%s)", path.name, verdict.verdict.value,
                            "; ".join(verdict.reasons))
                if verdict.accepted and verdict.published_path:
                    self.published = Path(verdict.published_path)
                    self._check_official_dir()
                    return self.published
            self._check_official_dir()
            return None

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for v in self.verdicts:
            counts[v.verdict.value] = counts.get(v.verdict.value, 0) + 1
        return {"evaluated": len(self.verdicts), "by_verdict": counts,
                "published": str(self.published) if self.published else None,
                "runner": self.runner.name, "runner_verified": bool(self.runner.verified)}


def write_run_summary(layout: PatcherLayout, gate: PatchGate, config: PatcherConfig) -> Path:
    return atomic_write_json(layout.audit / "patcher-summary.json", {
        "generated_at": utc_now(), "config": asdict(config), "gate": gate.summary(),
    })
