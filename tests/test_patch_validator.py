"""Fail-closed patch gate tests. Fake runners stand in for libCRS; no Docker or sidecar is involved."""
import json
from pathlib import Path
from typing import Optional

import jsonschema
import pytest

from agents import patch_validator as pv
from agents.patch_validator import CommandResult, Verdict

TS = pv.TestsStatus

PKG = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((PKG / "schemas" / "patch_validation.schema.json").read_text())
PATCH = "--- a/src/p.c\n+++ b/src/p.c\n@@ -1,2 +1,3 @@\n ctx\n+if (n > len) return -1;\n x\n"
NO_TEST = "No test script found (checked /src/run_tests.sh, /src/test.sh, $OSS_CRS_PROJ_PATH/test.sh)\n"


class FakeRunner:
    name = "fake"

    def __init__(self, *, build=None, povs=None, test=None, verified=True) -> None:
        self.verified = verified
        self.build = build or CommandResult("apply-patch-build", ["x"], 0, rebuild_id="7", logs_present=True)
        self.povs = povs if povs is not None else {}
        self.test = test or CommandResult("apply-patch-test", ["x"], 0, stdout="ALL TESTS OK\n", logs_present=True)
        self.calls: list[tuple] = []

    def apply_patch_build(self, patch, response_dir):
        self.calls.append(("build", Path(patch).name))
        return self.build

    def run_pov(self, pov, response_dir, *, harness, rebuild_id):
        self.calls.append(("pov", Path(pov).name, rebuild_id))
        return self.povs.get(Path(pov).name, CommandResult("run-pov", ["x"], 0, logs_present=True))

    def apply_patch_test(self, patch, response_dir):
        self.calls.append(("test", Path(patch).name))
        return self.test


@pytest.fixture
def env(tmp_path: Path):
    cand_dir = tmp_path / "work" / "candidate-patches"
    cand_dir.mkdir(parents=True)
    cand = cand_dir / "fix.diff"
    cand.write_text(PATCH)
    povs = tmp_path / "povs"
    povs.mkdir()
    for name in ("pov-b", "pov-a", ".hidden"):
        (povs / name).write_bytes(b"x")
    return cand, povs, tmp_path


def validate(env, runner, **kw):
    cand, povs, tmp = env
    return pv.validate_patch(cand, pov_dir=povs, harness="h", work_dir=tmp / "work", runner=runner,
                             patches_dir=tmp / "patches", **kw)


def official(tmp: Path) -> list[str]:
    d = tmp / "patches"
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def test_accepts_build_all_povs_and_executed_tests(env) -> None:
    runner = FakeRunner()
    v = validate(env, runner)
    assert v.verdict is Verdict.ACCEPTED, v.reasons
    assert v.tests_status is TS.PASSED
    # Every non-hidden PoV, in sorted order, each against the rebuild_id from the build.
    assert runner.calls == [("build", "fix.diff"), ("pov", "pov-a", "7"), ("pov", "pov-b", "7"), ("test", "fix.diff")]
    assert v.povs_passed == v.povs_total == 2
    names = official(env[2])
    assert names == [Path(v.published_path).name] and names[0].endswith(".diff")
    assert (env[2] / "patches" / names[0]).read_text() == PATCH
    jsonschema.validate(v.to_dict(), SCHEMA)


def test_no_test_script_is_not_available_never_passed(env) -> None:
    runner = FakeRunner(test=CommandResult("apply-patch-test", ["x"], 0, stdout=NO_TEST, logs_present=True))
    v = validate(env, runner)
    assert v.tests_status is TS.NOT_AVAILABLE
    assert v.verdict is Verdict.ACCEPTED  # default policy allow_not_available
    assert "passed" not in [s.step for s in v.steps if s.passed and s.step == "apply-patch-test"]
    test_step = [s for s in v.steps if s.step == "apply-patch-test"][0]
    assert test_step.passed is False
    jsonschema.validate(v.to_dict(), SCHEMA)


def test_no_test_script_rejected_under_require_passed(env) -> None:
    runner = FakeRunner(test=CommandResult("apply-patch-test", ["x"], 0, stdout=NO_TEST, logs_present=True))
    v = validate(env, runner, test_policy=pv.TestPolicy.REQUIRE_PASSED)
    assert v.verdict is Verdict.REJECTED
    assert v.tests_status is TS.NOT_AVAILABLE
    assert official(env[2]) == []


@pytest.mark.parametrize("result,status,verdict", [
    (CommandResult("apply-patch-test", ["x"], 1, stderr="FAIL t1", logs_present=True), TS.FAILED, Verdict.REJECTED),
    (CommandResult("apply-patch-test", ["x"], 124, stderr="timeout", logs_present=True), TS.FAILED, Verdict.REJECTED),
    (CommandResult("apply-patch-test", ["x"], 0, logs_present=False), TS.UNVERIFIED, Verdict.UNVERIFIED),
    (CommandResult("apply-patch-test", ["x"], None, error="missing retcode"), TS.UNVERIFIED, Verdict.UNVERIFIED),
    (CommandResult("apply-patch-test", ["x"], 1, stderr="Builder unavailable or timed out", logs_present=True),
     TS.UNVERIFIED, Verdict.UNVERIFIED),
])
def test_test_classification(env, result, status, verdict) -> None:
    v = validate(env, FakeRunner(test=result))
    assert v.tests_status is status
    assert v.verdict is verdict
    assert official(env[2]) == []


def test_pov_still_crashing_rejected_and_stops(env) -> None:
    runner = FakeRunner(povs={"pov-a": CommandResult("run-pov", ["x"], 1, stderr="ERROR: AddressSanitizer")})
    v = validate(env, runner)
    assert v.verdict is Verdict.REJECTED
    assert ("test", "fix.diff") not in runner.calls
    assert official(env[2]) == []


@pytest.mark.parametrize("retcode,verdict", [(124, Verdict.REJECTED), (127, Verdict.UNVERIFIED)])
def test_pov_timeout_and_setup_failure(env, retcode, verdict) -> None:
    v = validate(env, FakeRunner(povs={"pov-b": CommandResult("run-pov", ["x"], retcode)}))
    assert v.verdict is verdict and official(env[2]) == []


def test_build_failures(env) -> None:
    failed = FakeRunner(build=CommandResult("apply-patch-build", ["x"], 2, stderr="error: x"))
    assert validate(env, failed).verdict is Verdict.REJECTED
    down = FakeRunner(build=CommandResult("apply-patch-build", ["x"], 1, stderr="Builder unavailable or timed out"))
    assert validate(env, down).verdict is Verdict.UNVERIFIED
    no_id = FakeRunner(build=CommandResult("apply-patch-build", ["x"], 0, rebuild_id=None))
    assert validate(env, no_id).verdict is Verdict.UNVERIFIED
    assert official(env[2]) == []


def test_unavailable_builder_adapter_fails_closed(env, monkeypatch) -> None:
    assert validate(env, pv.UnconfirmedPatchRunner()).verdict is Verdict.UNVERIFIED
    assert validate(env, FakeRunner(verified=False)).verdict is Verdict.UNVERIFIED
    monkeypatch.setenv("PATH", str(env[2] / "no-bin"))
    v = validate(env, pv.LibCRSPatchRunner())
    assert v.verdict is Verdict.UNVERIFIED and "not on PATH" in " ".join(v.reasons)
    assert official(env[2]) == []


def test_no_local_povs_unverified_by_default(env) -> None:
    cand, povs, tmp = env
    for p in povs.iterdir():
        p.unlink()
    assert validate(env, FakeRunner()).verdict is Verdict.UNVERIFIED
    v = validate(env, FakeRunner(), allow_without_povs=True)
    assert v.verdict is Verdict.ACCEPTED and "allow_without_povs" in " ".join(v.reasons)


def test_forbidden_path_blocks_before_runtime(env) -> None:
    cand, _, tmp = env
    cand.write_text("--- a/build.sh\n+++ b/build.sh\n@@ -1 +1 @@\n-a\n+b\n")
    runner = FakeRunner()
    v = validate(env, runner)
    assert v.verdict is Verdict.REJECTED and runner.calls == []
    assert (tmp / "work" / "validation" / f"{v.patch_sha256[:16]}.paths.json").exists()


def test_candidate_inside_official_dir_rejected(env) -> None:
    _, _, tmp = env
    (tmp / "patches").mkdir()
    rogue = tmp / "patches" / "agent.diff"
    rogue.write_text(PATCH)
    v = pv.validate_patch(rogue, pov_dir=env[1], harness="h", work_dir=tmp / "work",
                          runner=FakeRunner(), patches_dir=tmp / "patches")
    assert v.verdict is Verdict.REJECTED
    assert official(tmp) == ["agent.diff"]  # nothing new published


def test_exactly_one_publication_per_run(env) -> None:
    cand, _, tmp = env
    assert validate(env, FakeRunner()).accepted
    second = cand.with_name("fix2.diff")
    second.write_text(PATCH.replace("-1;", "-2;"))
    v2 = pv.validate_patch(second, pov_dir=env[1], harness="h", work_dir=tmp / "work",
                           runner=FakeRunner(), patches_dir=tmp / "patches")
    assert v2.verdict is Verdict.REJECTED
    assert len(official(tmp)) == 1


def test_libcrs_runner_parses_response_dir_and_propagates_rebuild_id(env, monkeypatch) -> None:
    """Stub `libCRS` writes the response files documented in oss-crs libCRS/local.py."""
    _, _, tmp = env
    bindir = tmp / "bin"
    bindir.mkdir()
    log = tmp / "argv.txt"
    stub = bindir / "libCRS"
    stub.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{log}"\n'
        'cmd="$1"\n'
        'if [ "$cmd" = "run-pov" ]; then out="$3"; else out="$3"; fi\n'
        'mkdir -p "$out"\n'
        'echo 0 > "$out/retcode"\n'
        'if [ "$cmd" = "apply-patch-build" ]; then echo 42 > "$out/rebuild_id"; echo built > "$out/stdout.log"; fi\n'
        f'if [ "$cmd" = "apply-patch-test" ]; then printf "%s" "{NO_TEST.strip()}" > "$out/stdout.log"; fi\n'
    )
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    v = validate(env, pv.LibCRSPatchRunner())
    assert v.verdict is Verdict.ACCEPTED, v.reasons
    assert v.rebuild_id == "42"
    assert v.tests_status is TS.NOT_AVAILABLE
    lines = log.read_text().splitlines()
    assert lines[0].startswith("apply-patch-build ")
    pov_lines = [line for line in lines if line.startswith("run-pov ")]
    assert len(pov_lines) == 2 and all(line.endswith("--harness h --rebuild-id 42") for line in pov_lines)
    assert lines[-1].startswith("apply-patch-test ")
