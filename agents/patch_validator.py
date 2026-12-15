"""Fail-closed patch validation gate for the team Patcher.

Pipeline for one candidate diff that the agent wrote to the private
``<work_dir>/candidate-patches`` directory:

1. format and forbidden-path check (:mod:`agents.forbidden_paths`);
2. ``libCRS apply-patch-build <patch> <response_dir>`` must return retcode 0 and
   write ``<response_dir>/rebuild_id``;
3. ``libCRS run-pov <pov> <response_dir> --harness H --rebuild-id <id>`` must
   return retcode 0 (no crash) for **every** regular PoV file, in sorted order;
4. ``libCRS apply-patch-test <patch> <response_dir>`` is classified as
   ``passed`` / ``failed`` / ``not_available`` / ``unverified`` and checked
   against the configured :class:`TestPolicy`;
5. only then is one normal, non-empty ``.diff`` written into the official
   ``patches_dir``, exactly once per run.

Interface source (checked-out oss-crs): ``libCRS/libCRS/cli/main.py``,
``libCRS/libCRS/local.py`` (``apply_patch_build``, ``run_pov``,
``apply_patch_test``) and ``oss-crs-infra/builder-sidecar/run_tests.sh``. That
script exits 0 and prints "No test script found" when neither
``/src/run_tests.sh``, ``/src/test.sh`` nor ``$OSS_CRS_PROJ_PATH/test.sh``
exists, so retcode 0 on its own is **never** recorded as tests passed.

A missing binary, missing retcode file, missing rebuild id, unreachable
builder/runner, or unverified adapter produces ``unverified``. None of these
produces ``accepted``.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Optional, Protocol, runtime_checkable

from .audit_logger import (
    AuditLog,
    atomic_write_json,
    ensure_dir,
    publish_final,
    redact_text,
    sha256_file,
    utc_now,
)
from .forbidden_paths import PathPolicy, check_patch, write_verdict

SCHEMA_VERSION = 2
TIMEOUT_RETCODE = 124
SETUP_FAILURE_RETCODE = 127
DEFAULT_BUILD_TIMEOUT_S = 3600
# local.py::run_pov uses a 180 s HTTP timeout; the wrapper allows extra margin.
DEFAULT_POV_TIMEOUT_S = 300
DEFAULT_TEST_TIMEOUT_S = 3600
_EXCERPT_CHARS = 4000

NO_TEST_MARKER = "No test script found"
# Texts libCRS writes (with retcode 1) when a sidecar is unreachable or times out.
_INFRA_FAILURE_MARKERS = ("Builder unavailable or timed out", "Runner unavailable")


class Verdict(str, Enum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    UNVERIFIED = "unverified"


class TestsStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    NOT_AVAILABLE = "not_available"
    UNVERIFIED = "unverified"


class TestPolicy(str, Enum):
    """What the gate accepts from ``apply-patch-test``.

    ``require_passed`` accepts only ``passed``. ``allow_not_available`` also
    accepts ``not_available``, which is recorded as such and never as passed.
    ``failed`` and ``unverified`` are never accepted.
    """

    REQUIRE_PASSED = "require_passed"
    ALLOW_NOT_AVAILABLE = "allow_not_available"

    def accepts(self, status: TestsStatus) -> bool:
        if status is TestsStatus.PASSED:
            return True
        return self is TestPolicy.ALLOW_NOT_AVAILABLE and status is TestsStatus.NOT_AVAILABLE


@dataclass
class CommandResult:
    """Output of one libCRS command. stdout, stderr and retcode are all kept."""

    step: str
    command: list[str]
    retcode: Optional[int]
    process_returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    response_dir: Optional[str] = None
    rebuild_id: Optional[str] = None
    error: Optional[str] = None
    logs_present: bool = False


@runtime_checkable
class PatchRunner(Protocol):
    name: str
    verified: bool

    def apply_patch_build(self, patch: Path, response_dir: Path) -> CommandResult: ...

    def run_pov(self, pov: Path, response_dir: Path, *, harness: str, rebuild_id: Optional[str]) -> CommandResult: ...

    def apply_patch_test(self, patch: Path, response_dir: Path) -> CommandResult: ...


class UnconfirmedPatchRunner:
    """Placeholder adapter. It never runs anything and always reports unverified."""

    name = "unconfirmed"
    verified = False

    def _none(self, step: str) -> CommandResult:
        return CommandResult(step=step, command=[], retcode=None,
                             error="no confirmed patch validation runtime is configured")

    def apply_patch_build(self, patch: Path, response_dir: Path) -> CommandResult:
        return self._none("apply-patch-build")

    def run_pov(self, pov: Path, response_dir: Path, *, harness: str, rebuild_id: Optional[str]) -> CommandResult:
        return self._none("run-pov")

    def apply_patch_test(self, patch: Path, response_dir: Path) -> CommandResult:
        return self._none("apply-patch-test")


def _read(path: Path) -> Optional[str]:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return None


class LibCRSPatchRunner:
    """Calls the libCRS CLI and reads its response-dir contract.

    That contract, from ``oss-crs/libCRS/libCRS/local.py``: ``retcode`` is
    always written; ``rebuild_id`` is written only when a build succeeds;
    ``stdout.log`` and ``stderr.log`` are copied from the sidecar output when
    present.
    """

    name = "libcrs-cli"
    verified = True

    def __init__(self, *, executable: str = "libCRS", build_timeout_s: int = DEFAULT_BUILD_TIMEOUT_S,
                 pov_timeout_s: int = DEFAULT_POV_TIMEOUT_S, test_timeout_s: int = DEFAULT_TEST_TIMEOUT_S) -> None:
        self.executable = executable
        self.build_timeout_s = build_timeout_s
        self.pov_timeout_s = pov_timeout_s
        self.test_timeout_s = test_timeout_s

    def _call(self, step: str, args: list[str], response_dir: Path, timeout_s: int) -> CommandResult:
        cmd = [self.executable, step, *args]
        if shutil.which(self.executable) is None:
            return CommandResult(step=step, command=cmd, retcode=None, error=f"{self.executable} not on PATH")
        if response_dir.exists():
            shutil.rmtree(response_dir)
        ensure_dir(response_dir.parent)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            return CommandResult(step=step, command=cmd, retcode=None, response_dir=str(response_dir),
                                 error=f"{step} exceeded {timeout_s}s wall clock")
        except OSError as exc:
            return CommandResult(step=step, command=cmd, retcode=None, error=f"{step} failed to start: {exc}")
        stdout = _read(response_dir / "stdout.log")
        stderr = _read(response_dir / "stderr.log")
        raw = (_read(response_dir / "retcode") or "").strip()
        result = CommandResult(
            step=step, command=cmd, retcode=None, process_returncode=proc.returncode,
            stdout=stdout if stdout is not None else proc.stdout,
            stderr=stderr if stderr is not None else proc.stderr,
            response_dir=str(response_dir),
            logs_present=stdout is not None or stderr is not None,
        )
        if not re.fullmatch(r"-?\d+", raw):
            result.error = f"missing or unparsable {response_dir / 'retcode'} (process rc={proc.returncode})"
            return result
        result.retcode = int(raw)
        result.rebuild_id = (_read(response_dir / "rebuild_id") or "").strip() or None
        return result

    def apply_patch_build(self, patch: Path, response_dir: Path) -> CommandResult:
        return self._call("apply-patch-build", [str(patch), str(response_dir)], response_dir, self.build_timeout_s)

    def run_pov(self, pov: Path, response_dir: Path, *, harness: str, rebuild_id: Optional[str]) -> CommandResult:
        args = [str(pov), str(response_dir), "--harness", harness]
        if rebuild_id:
            args += ["--rebuild-id", rebuild_id]
        return self._call("run-pov", args, response_dir, self.pov_timeout_s)

    def apply_patch_test(self, patch: Path, response_dir: Path) -> CommandResult:
        return self._call("apply-patch-test", [str(patch), str(response_dir)], response_dir, self.test_timeout_s)


def is_infra_failure(result: CommandResult) -> bool:
    return any(marker in result.stderr for marker in _INFRA_FAILURE_MARKERS)


def classify_tests(result: CommandResult) -> tuple[TestsStatus, str]:
    """Classify an ``apply-patch-test`` result. Never infers ``passed`` from retcode alone."""
    if result.error is not None or result.retcode is None:
        return TestsStatus.UNVERIFIED, f"no test result: {result.error}"
    combined = f"{result.stdout}\n{result.stderr}"
    if result.retcode != 0:
        if is_infra_failure(result):
            return TestsStatus.UNVERIFIED, f"builder unavailable (retcode {result.retcode})"
        return TestsStatus.FAILED, f"test script failed (retcode {result.retcode})"
    if NO_TEST_MARKER in combined:
        return TestsStatus.NOT_AVAILABLE, "runner reported no test script (retcode 0 is not a pass)"
    if not result.logs_present or not combined.strip():
        return TestsStatus.UNVERIFIED, "retcode 0 but no test output to show that a test script ran"
    return TestsStatus.PASSED, "test script ran and returned 0"


@dataclass
class StepRecord:
    step: str
    target: Optional[str]
    command: list[str]
    retcode: Optional[int]
    process_returncode: Optional[int]
    passed: bool
    error: Optional[str]
    response_dir: Optional[str]
    rebuild_id: Optional[str]
    stdout_excerpt: str
    stderr_excerpt: str


@dataclass
class PatchVerdict:
    schema_version: int
    candidate: str
    candidate_name: str
    patch_sha256: Optional[str]
    harness: str
    runner: str
    runner_verified: bool
    verdict: Verdict
    reasons: list[str]
    test_policy: str
    path_check: Optional[dict[str, Any]] = None
    steps: list[StepRecord] = field(default_factory=list)
    povs_total: int = 0
    povs_passed: int = 0
    rebuild_id: Optional[str] = None
    tests_status: Optional[TestsStatus] = None
    published_path: Optional[str] = None
    evaluated_at: str = field(default_factory=utc_now)
    note: str = ("Local gate only. CRC-Evaluate's PatchVerificationEngine (fresh clone, "
                 "benchmark exclude list, all CPV PoV variants, test.sh) is authoritative.")

    @property
    def accepted(self) -> bool:
        return self.verdict is Verdict.ACCEPTED

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict.value
        data["tests_status"] = self.tests_status.value if self.tests_status else None
        return data


@dataclass(frozen=True)
class PatcherLayout:
    """Private Patcher directories. All live under the run's work dir."""

    root: Path

    @property
    def candidate_patches(self) -> Path:
        return self.root / "candidate-patches"

    @property
    def rca(self) -> Path:
        return self.root / "rca"

    @property
    def context(self) -> Path:
        return self.root / "context"

    @property
    def validation(self) -> Path:
        return self.root / "validation"

    @property
    def audit(self) -> Path:
        return self.root / "audit"

    def create(self) -> "PatcherLayout":
        for path in (self.candidate_patches, self.rca, self.context, self.validation, self.audit):
            ensure_dir(path)
        return self


def list_povs(pov_dir: Path) -> list[Path]:
    """Regular, non-hidden, non-symlink files under ``pov_dir``, in sorted relative-path order."""
    pov_dir = Path(pov_dir)
    if not pov_dir.is_dir():
        return []
    files = [p for p in pov_dir.rglob("*")
             if p.is_file() and not p.is_symlink()
             and not any(part.startswith(".") for part in p.relative_to(pov_dir).parts)]
    return sorted(files, key=lambda p: p.relative_to(pov_dir).as_posix())


def _record(result: CommandResult, *, target: Optional[str], passed: bool) -> StepRecord:
    return StepRecord(
        step=result.step, target=target, command=result.command, retcode=result.retcode,
        process_returncode=result.process_returncode, passed=passed, error=result.error,
        response_dir=result.response_dir, rebuild_id=result.rebuild_id,
        stdout_excerpt=redact_text(result.stdout[-_EXCERPT_CHARS:]),
        stderr_excerpt=redact_text(result.stderr[-_EXCERPT_CHARS:]),
    )


def _publish_marker(layout: PatcherLayout) -> Path:
    return layout.validation / "published.json"


def already_published(layout: PatcherLayout) -> bool:
    return _publish_marker(layout).exists()


def _is_inside(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def _finish(verdict: PatchVerdict, layout: PatcherLayout, key: str, audit: Optional[AuditLog]) -> PatchVerdict:
    atomic_write_json(layout.validation / f"{key}.verdict.json", verdict.to_dict())
    if audit is not None:
        audit.event("patch_verdict", candidate=verdict.candidate_name, sha256=verdict.patch_sha256,
                    verdict=verdict.verdict.value, reasons=verdict.reasons,
                    povs=f"{verdict.povs_passed}/{verdict.povs_total}",
                    tests_status=verdict.tests_status.value if verdict.tests_status else None,
                    published_path=verdict.published_path)
    return verdict


def validate_patch(
    candidate: Path,
    *,
    pov_dir: Path,
    harness: str,
    work_dir: Path,
    runner: PatchRunner,
    patches_dir: Optional[Path] = None,
    policy: Optional[PathPolicy] = None,
    benchmark_excludes: Iterable[str] = (),
    repo_root: Optional[Path] = None,
    allow_without_povs: bool = False,
    test_policy: TestPolicy = TestPolicy.ALLOW_NOT_AVAILABLE,
    audit: Optional[AuditLog] = None,
) -> PatchVerdict:
    """Validate one candidate diff and publish it to ``patches_dir`` only if accepted."""
    layout = PatcherLayout(Path(work_dir)).create()
    candidate = Path(candidate)
    verdict = PatchVerdict(
        schema_version=SCHEMA_VERSION, candidate=str(candidate), candidate_name=candidate.name,
        patch_sha256=None, harness=harness, runner=getattr(runner, "name", type(runner).__name__),
        runner_verified=bool(getattr(runner, "verified", False)), verdict=Verdict.REJECTED, reasons=[],
        test_policy=test_policy.value,
    )
    key = re.sub(r"[^A-Za-z0-9._-]", "_", candidate.name).lstrip(".") or "candidate"

    if candidate.is_symlink() or not candidate.is_file():
        verdict.reasons.append("candidate is not a regular file")
        return _finish(verdict, layout, key, audit)
    if patches_dir is not None and _is_inside(candidate, Path(patches_dir)):
        verdict.reasons.append("candidate lives in the official patches_dir; candidates must be private")
        return _finish(verdict, layout, key, audit)
    digest = sha256_file(candidate)
    verdict.patch_sha256 = digest
    key = digest[:16]
    text = candidate.read_bytes().decode("utf-8", errors="surrogateescape")

    path_verdict = check_patch(text, repo_root=repo_root, policy=policy, benchmark_excludes=benchmark_excludes)
    write_verdict(path_verdict, layout.validation / f"{key}.paths.json")
    verdict.path_check = path_verdict.to_dict()
    if not path_verdict.accepted:
        verdict.reasons.append("forbidden-path/format check failed: " + "; ".join(path_verdict.reasons))
        return _finish(verdict, layout, key, audit)

    if patches_dir is not None and already_published(layout):
        verdict.reasons.append("a patch has already been published for this run; only one is allowed")
        return _finish(verdict, layout, key, audit)

    if not isinstance(runner, PatchRunner) or not getattr(runner, "verified", False):
        verdict.verdict = Verdict.UNVERIFIED
        verdict.reasons.append("runner adapter is not a verified patch-validation runtime")
        return _finish(verdict, layout, key, audit)

    povs = list_povs(pov_dir)
    verdict.povs_total = len(povs)
    if not povs and not allow_without_povs:
        verdict.verdict = Verdict.UNVERIFIED
        verdict.reasons.append("no local PoV files; cannot show that the patch prevents the crash")
        return _finish(verdict, layout, key, audit)

    run_root = layout.validation / key
    build = runner.apply_patch_build(candidate, run_root / "build")
    build_ok = build.error is None and build.retcode == 0 and bool(build.rebuild_id)
    verdict.steps.append(_record(build, target=None, passed=build_ok))
    if build.error is not None or build.retcode is None:
        verdict.verdict = Verdict.UNVERIFIED
        verdict.reasons.append(f"apply-patch-build produced no result: {build.error}")
        return _finish(verdict, layout, key, audit)
    if build.retcode != 0:
        if is_infra_failure(build):
            verdict.verdict = Verdict.UNVERIFIED
            verdict.reasons.append(f"builder unavailable (retcode {build.retcode})")
        else:
            verdict.reasons.append(f"apply-patch-build failed (retcode {build.retcode})")
        return _finish(verdict, layout, key, audit)
    if not build.rebuild_id:
        verdict.verdict = Verdict.UNVERIFIED
        verdict.reasons.append("apply-patch-build returned 0 but wrote no rebuild_id")
        return _finish(verdict, layout, key, audit)
    verdict.rebuild_id = build.rebuild_id

    for index, pov in enumerate(povs):
        res = runner.run_pov(pov, run_root / f"pov-{index:04d}", harness=harness, rebuild_id=build.rebuild_id)
        ok = res.error is None and res.retcode == 0
        verdict.steps.append(_record(res, target=pov.name, passed=ok))
        if res.error is not None or res.retcode is None:
            verdict.verdict = Verdict.UNVERIFIED
            verdict.reasons.append(f"run-pov {pov.name} produced no result: {res.error}")
            return _finish(verdict, layout, key, audit)
        if res.retcode != 0 and is_infra_failure(res):
            verdict.verdict = Verdict.UNVERIFIED
            verdict.reasons.append(f"runner unavailable for {pov.name} (retcode {res.retcode})")
            return _finish(verdict, layout, key, audit)
        if res.retcode == TIMEOUT_RETCODE:
            verdict.reasons.append(f"run-pov {pov.name} timed out on the patched build (retcode 124)")
            return _finish(verdict, layout, key, audit)
        if res.retcode == SETUP_FAILURE_RETCODE:
            verdict.verdict = Verdict.UNVERIFIED
            verdict.reasons.append(f"run-pov {pov.name}: harness missing or setup failure (retcode 127)")
            return _finish(verdict, layout, key, audit)
        if res.retcode != 0:
            verdict.reasons.append(f"PoV {pov.name} still crashes the patched build (retcode {res.retcode})")
            return _finish(verdict, layout, key, audit)
        verdict.povs_passed += 1

    test = runner.apply_patch_test(candidate, run_root / "test")
    status, detail = classify_tests(test)
    verdict.tests_status = status
    verdict.steps.append(_record(test, target=None, passed=status is TestsStatus.PASSED))
    if status is TestsStatus.UNVERIFIED:
        verdict.verdict = Verdict.UNVERIFIED
        verdict.reasons.append(f"apply-patch-test: {detail}")
        return _finish(verdict, layout, key, audit)
    if not test_policy.accepts(status):
        verdict.reasons.append(f"apply-patch-test: {detail}; not accepted by test policy {test_policy.value}")
        return _finish(verdict, layout, key, audit)

    verdict.verdict = Verdict.ACCEPTED
    verdict.reasons.append(
        f"build ok (rebuild_id {build.rebuild_id}); {verdict.povs_passed}/{verdict.povs_total} PoV(s) "
        f"no longer crash; tests_status={status.value} ({detail})")
    if not povs:
        verdict.reasons.append("accepted without local PoVs because allow_without_povs=True")
    if patches_dir is not None:
        try:
            official = publish_final(candidate, Path(patches_dir), f"team-{digest[:16]}.diff")
        except (OSError, ValueError) as exc:
            verdict.verdict = Verdict.UNVERIFIED
            verdict.reasons.append(f"validated but publication failed: {exc}")
            return _finish(verdict, layout, key, audit)
        verdict.published_path = str(official)
        atomic_write_json(_publish_marker(layout), {
            "published_path": str(official), "patch_sha256": digest, "candidate": candidate.name,
            "published_at": utc_now(), "tests_status": status.value,
        })
    return _finish(verdict, layout, key, audit)
