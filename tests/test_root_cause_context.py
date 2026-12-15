import json
from pathlib import Path

import jsonschema

from agents.context_builder import build_context, resolve_source_path, write_context
from agents.patch_validator import CommandResult, UnconfirmedPatchRunner
from agents.root_cause import analyze

PKG = Path(__file__).resolve().parents[1]
ASAN = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4
READ of size 4 at 0x1 thread T0
    #0 0x10 in parse_item /src/proj/src/parser.c:6:10
    #1 0x11 in LLVMFuzzerTestOneInput /src/proj/fuzz/fuzz.c:3:3

SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/src/parser.c:6:10 in parse_item
"""


class BaseRunner:
    name = "fake"
    verified = True

    def __init__(self):
        self.rebuild_ids = []

    def run_pov(self, pov, response_dir, *, harness, rebuild_id):
        self.rebuild_ids.append(rebuild_id)
        return CommandResult("run-pov", ["x"], 1, stderr=ASAN)


def make_setup(tmp_path: Path):
    src = tmp_path / "src" / "proj" / "src"
    src.mkdir(parents=True)
    (src / "parser.c").write_text("\n".join(f"line {i}" for i in range(1, 21)) + "\n")
    povs = tmp_path / "povs"
    povs.mkdir()
    (povs / "p1").write_bytes(b"a")
    diff = tmp_path / "ref.diff"
    diff.write_text("--- a/src/parser.c\n+++ b/src/parser.c\n@@ -5,1 +5,1 @@\n-a\n+b\n")
    return tmp_path / "src", povs, diff


def test_rca_replays_base_build_and_ranks_crash_site(tmp_path: Path) -> None:
    src, povs, diff = make_setup(tmp_path)
    runner = BaseRunner()
    report = analyze(pov_dir=povs, diffs=[diff], bug_candidates=[], harness="h", sanitizer="address",
                     runner=runner, rca_dir=tmp_path / "rca")
    assert runner.rebuild_ids == [None]  # base (unpatched) build
    assert report.status == "hypothesis"
    assert report.suspects[0].function == "parse_item" and report.suspects[0].line == 6
    data = json.loads((tmp_path / "rca" / "rca.json").read_text())
    jsonschema.validate(data, json.loads((PKG / "schemas" / "root_cause.schema.json").read_text()))

    ctx = build_context(report, src, extra_files=report.delta_files, radius=2)
    assert ctx.snippets[0].file == "proj/src/parser.c"
    assert (ctx.snippets[0].start_line, ctx.snippets[0].end_line) == (4, 8)
    out = write_context(ctx, tmp_path / "ctx")
    assert "untrusted data" in out.read_text()


def test_rca_with_unverified_runner_does_not_replay(tmp_path: Path) -> None:
    _, povs, diff = make_setup(tmp_path)
    report = analyze(pov_dir=povs, diffs=[diff], bug_candidates=[], harness="h", sanitizer="address",
                     runner=UnconfirmedPatchRunner(), rca_dir=tmp_path / "rca")
    assert report.povs[0].runner_error == "runner not verified"
    assert report.delta_files == ["src/parser.c"]


def test_context_confined_to_source_root(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "secret.c").write_text("x")
    assert resolve_source_path(str(tmp_path / "secret.c"), root, {}) is None
    assert resolve_source_path("../secret.c", root, {}) is None
