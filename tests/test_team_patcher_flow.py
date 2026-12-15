"""patcher.process_inputs wiring: the agent gets the private candidate dir; nothing reaches /patches unverified."""
from pathlib import Path
from types import SimpleNamespace

import patcher
from agents import team_patcher

PATCH = "--- a/src/p.c\n+++ b/src/p.c\n@@ -1 +1 @@\n-a\n+b\n"


class FakeAgent:
    def __init__(self):
        self.kwargs = None

    def run(self, source_dir, pov_dir, bug_candidate_dir, diff_dir, seed_dir, harness, patches_dir,
            work_dir, *, language="c", sanitizer="address", extra_instructions="", validation_dir=None):
        self.kwargs = dict(patches_dir=patches_dir, extra_instructions=extra_instructions,
                           validation_dir=validation_dir)
        (Path(patches_dir) / "fix.diff").write_text(PATCH)
        return True


def test_candidates_go_private_and_unconfirmed_runner_submits_nothing(tmp_path, monkeypatch) -> None:
    work = tmp_path / "work"
    monkeypatch.setattr(patcher, "WORK_DIR", work)
    monkeypatch.setattr(patcher, "TEAM_WORK_DIR", work / "agent" / "team")
    monkeypatch.setattr(patcher, "PATCHES_DIR", tmp_path / "patches")
    monkeypatch.setattr(patcher, "POV_DIR", tmp_path / "povs")
    monkeypatch.setattr(patcher, "_reset_source", lambda d: None)
    (tmp_path / "povs").mkdir()
    (tmp_path / "povs" / "p").write_bytes(b"x")
    (tmp_path / "patches").mkdir()
    submitted = []
    monkeypatch.setattr(patcher, "crs", SimpleNamespace(submit=lambda t, p: submitted.append(p)))
    monkeypatch.setenv("TEAM_PATCHER_RUNNER", "none")
    agent = FakeAgent()

    ok = patcher.process_inputs([tmp_path / "povs" / "p"], [], [], tmp_path, agent, [])

    assert ok is False and submitted == []
    assert agent.kwargs["patches_dir"] == work / "agent" / "team" / "candidate-patches"
    assert "candidate-patches" in agent.kwargs["extra_instructions"]
    assert list((tmp_path / "patches").iterdir()) == []
    verdicts = list((work / "agent" / "team" / "validation").glob("*.verdict.json"))
    assert len(verdicts) == 1 and '"unverified"' in verdicts[0].read_text()
    assert (work / "agent" / "team" / "audit" / "patcher-summary.json").exists()


def test_test_policy_env_parsing(monkeypatch) -> None:
    monkeypatch.setenv("TEAM_PATCHER_TEST_POLICY", "require_passed")
    assert team_patcher.PatcherConfig.from_env().test_policy == "require_passed"
    monkeypatch.setenv("TEAM_PATCHER_TEST_POLICY", "bogus")
    assert team_patcher.PatcherConfig.from_env().test_policy == "require_passed"
    monkeypatch.delenv("TEAM_PATCHER_TEST_POLICY")
    assert team_patcher.PatcherConfig.from_env().test_policy == "allow_not_available"
