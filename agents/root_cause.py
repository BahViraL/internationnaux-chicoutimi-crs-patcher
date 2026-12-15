"""Deterministic, structured root-cause evidence for the team Patcher.

This module gathers facts: sanitizer reports from replaying each boot-time PoV
on the *unpatched* base build, the files touched by the delta diff, and
locations named in bug-candidate reports. From these it builds a ranked list of
suspect locations. The result is labelled ``hypothesis``. Deciding the actual
root cause is left to the agent, whose conclusions must be checked by the patch
validation gate.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Optional

from .audit_logger import AuditLog, atomic_write_json, sha256_file, utc_now
from .crash_parser import CrashReport, parse_sanitizer_output
from .patch_validator import PatchRunner, list_povs

SCHEMA_VERSION = 1
_DIFF_FILE_RE = re.compile(r"^\+\+\+ (?:b/)?(?P<path>\S+)")


@dataclass
class PovEvidence:
    pov: str
    sha256: str
    base_retcode: Optional[int]
    runner_error: Optional[str]
    crash: Optional[dict[str, Any]]


@dataclass
class SuspectLocation:
    file: str
    function: Optional[str]
    line: Optional[int]
    weight: float
    evidence: list[str] = field(default_factory=list)


@dataclass
class RootCauseReport:
    schema_version: int
    status: str
    harness: str
    sanitizer: str
    povs: list[PovEvidence]
    bug_types: list[str]
    signatures: list[str]
    delta_files: list[str]
    bug_candidate_locations: list[dict[str, Any]]
    suspects: list[SuspectLocation]
    generated_at: str = field(default_factory=utc_now)
    note: str = "Deterministic evidence summary; suspects are hypotheses, not a confirmed root cause."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def diff_files(diffs: Iterable[Path]) -> list[str]:
    out: set[str] = set()
    for diff in diffs:
        try:
            for line in Path(diff).read_text(errors="replace").splitlines():
                m = _DIFF_FILE_RE.match(line)
                if m and m.group("path") != "/dev/null":
                    out.add(m.group("path"))
        except OSError:
            continue
    return sorted(out)


def bug_candidate_locations(paths: Iterable[Path], limit: int = 50) -> list[dict[str, Any]]:
    """Best-effort extraction of ``file:line`` locations from SARIF or JSON reports."""
    locs: list[dict[str, Any]] = []
    for path in sorted(Path(p) for p in paths):
        try:
            data = json.loads(path.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        for run in (data.get("runs") or []) if isinstance(data, dict) else []:
            for res in run.get("results") or []:
                for loc in res.get("locations") or []:
                    phys = loc.get("physicalLocation") or {}
                    uri = (phys.get("artifactLocation") or {}).get("uri")
                    line = (phys.get("region") or {}).get("startLine")
                    if uri:
                        locs.append({"source": path.name, "file": uri, "line": line,
                                     "rule": res.get("ruleId")})
    return locs[:limit]


def collect_base_crashes(povs: list[Path], *, runner: PatchRunner, harness: str,
                         response_root: Path) -> list[tuple[Path, Optional[int], Optional[str], Optional[CrashReport]]]:
    """Replay each PoV on the unpatched base build (no ``--rebuild-id``) and parse the report."""
    out = []
    for index, pov in enumerate(povs):
        if not getattr(runner, "verified", False):
            out.append((pov, None, "runner not verified", None))
            continue
        res = runner.run_pov(pov, response_root / f"base-{index:04d}", harness=harness, rebuild_id=None)
        report = parse_sanitizer_output(f"{res.stderr}\n{res.stdout}") if res.error is None else None
        out.append((pov, res.retcode, res.error, report))
    return out


def _is_project_file(path: Optional[str]) -> bool:
    if not path:
        return False
    lowered = path.lower()
    return not any(m in lowered for m in ("compiler-rt/", "/llvm-project/", "libfuzzer/", "/usr/include/"))


def build_report(*, harness: str, sanitizer: str,
                 crashes: list[tuple[Path, Optional[int], Optional[str], Optional[CrashReport]]],
                 delta_files: list[str], candidate_locs: list[dict[str, Any]],
                 max_suspects: int = 15) -> RootCauseReport:
    evidence: list[PovEvidence] = []
    weights: Counter[tuple[str, Optional[str], Optional[int]]] = Counter()
    notes: dict[tuple[str, Optional[str], Optional[int]], list[str]] = {}
    bug_types: set[str] = set()
    signatures: set[str] = set()
    delta_names = {PurePosixPath(p).name for p in delta_files}

    for pov, retcode, error, report in crashes:
        evidence.append(PovEvidence(pov=pov.name, sha256=sha256_file(pov), base_retcode=retcode,
                                    runner_error=error, crash=report.to_dict() if report else None))
        if report is None:
            continue
        if report.bug_type:
            bug_types.add(report.bug_type)
        if report.signature:
            signatures.add(report.signature)
        depth = 0
        for frame in report.frames:
            if frame.is_noise() or not _is_project_file(frame.file):
                continue
            key = (frame.file or "", frame.function, frame.line)
            weight = max(1.0, 4.0 - depth)  # the crash site outweighs its callers
            if PurePosixPath(frame.file or "").name in delta_names:
                weight += 2.0
            weights[key] += weight
            notes.setdefault(key, []).append(f"{pov.name}: frame #{frame.index} ({report.bug_type})")
            depth += 1
            if depth >= 5:
                break

    for loc in candidate_locs:
        key = (str(loc.get("file")), None, loc.get("line") if isinstance(loc.get("line"), int) else None)
        weights[key] += 0.5
        notes.setdefault(key, []).append(f"bug-candidate {loc.get('source')}: {loc.get('rule')}")

    suspects = [SuspectLocation(file=k[0], function=k[1], line=k[2], weight=round(w, 3), evidence=notes[k])
                for k, w in weights.items()]
    suspects.sort(key=lambda s: (-s.weight, s.file, s.line or 0, s.function or ""))
    has_crash = any(e.crash for e in evidence)
    return RootCauseReport(
        schema_version=SCHEMA_VERSION,
        status="hypothesis" if has_crash or suspects else "insufficient-evidence",
        harness=harness, sanitizer=sanitizer, povs=evidence, bug_types=sorted(bug_types),
        signatures=sorted(signatures), delta_files=delta_files, bug_candidate_locations=candidate_locs,
        suspects=suspects[:max_suspects],
    )


def analyze(*, pov_dir: Path, diffs: Iterable[Path], bug_candidates: Iterable[Path], harness: str,
            sanitizer: str, runner: PatchRunner, rca_dir: Path, replay_base: bool = True,
            audit: Optional[AuditLog] = None) -> RootCauseReport:
    povs = list_povs(pov_dir)
    if replay_base:
        crashes = collect_base_crashes(povs, runner=runner, harness=harness, response_root=rca_dir / "base-replay")
    else:
        crashes = [(p, None, "base replay disabled", None) for p in povs]
    report = build_report(harness=harness, sanitizer=sanitizer, crashes=crashes,
                          delta_files=diff_files(diffs), candidate_locs=bug_candidate_locations(bug_candidates))
    atomic_write_json(rca_dir / "rca.json", report.to_dict())
    if audit is not None:
        audit.event("rca", status=report.status, povs=len(povs), suspects=len(report.suspects),
                    bug_types=report.bug_types)
    return report
