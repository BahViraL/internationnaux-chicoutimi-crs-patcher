from pathlib import Path

import pytest

from agents.forbidden_paths import PathPolicy, check_patch, load_benchmark_excludes, parse_unified_diff

GOOD = """diff --git a/src/parser.c b/src/parser.c
index 1111111..2222222 100644
--- a/src/parser.c
+++ b/src/parser.c
@@ -40,4 +40,6 @@ int parse_buffer_section(const uint8_t *buf, size_t len)
   size_t n = buf[0];
-  memcpy(out, buf + 1, n);
+  if (n > len - 1)
+    return -1;
+  memcpy(out, buf + 1, n);
   return 0;
 }
\\ No newline at end of file
diff --git a/include/parser.h b/include/parser.h
--- a/include/parser.h
+++ b/include/parser.h
@@ -1 +1 @@
-int x;
+int y;
"""


def diff_for(path: str, *, old: str | None = None) -> str:
    old = old or path
    return (f"diff --git a/{old} b/{path}\n--- a/{old}\n+++ b/{path}\n"
            "@@ -1,1 +1,1 @@\n-a\n+b\n")


def test_parse_good_diff_paths() -> None:
    parsed = parse_unified_diff(GOOD)
    assert parsed.ok, parsed.errors
    assert [c.paths() for c in parsed.files] == [["src/parser.c"], ["include/parser.h"]]
    assert [c.hunks for c in parsed.files] == [1, 1]
    verdict = check_patch(GOOD)
    assert verdict.accepted, verdict.reasons
    assert verdict.patch_sha256 and len(verdict.patch_sha256) == 64


def test_plain_unified_diff_without_git_header() -> None:
    text = "--- a/lib/x.c\n+++ b/lib/x.c\n@@ -1,2 +1,2 @@\n ctx\n-a\n+b\n"
    assert check_patch(text).accepted


@pytest.mark.parametrize("text,needle", [
    ("", "empty diff"),
    ("   \n", "empty diff"),
    ("just some text\n", "no file headers"),
    ("--- a/x.c\n+++ b/x.c\n@@ -1,3 +1,3 @@\n-a\n+b\n", "line counts"),
    ("--- a/x.c\n+++ b/x.c\n@@ bogus @@\n", "malformed hunk"),
    ("--- x.c\n+++ x.c\n@@ -1 +1 @@\n-a\n+b\n", "prefix"),
    ('--- "a/x y.c"\n+++ "b/x y.c"\n@@ -1 +1 @@\n-a\n+b\n', "quoted"),
    ("--- a/x.c\n+++ b/x.c\n", "no hunks"),
    ("diff --git a/x.c b/x.c\nGIT binary patch\nliteral 1\nA\n", "binary"),
])
def test_rejects_empty_and_malformed(text: str, needle: str) -> None:
    v = check_patch(text)
    assert not v.accepted
    assert any(needle in r for r in v.reasons), v.reasons


@pytest.mark.parametrize("path", ["../etc/passwd.c", "src/../../x.c", "/abs/x.c", "src//x.c", "src/./x.c"])
def test_rejects_traversal_and_non_normalized(path: str) -> None:
    v = check_patch(diff_for(path))
    assert not v.accepted


@pytest.mark.parametrize("path", [
    ".aixcc/ref.diff", "build.sh", "proj/test.sh", "Makefile", "CMakeLists.txt", "fuzz/fuzz_parse.c",
    "src/foo_fuzzer.cc", "tests/test_parser.c", "docs/readme.c", "README.md", "data/crash.blob", "x.log",
    "configure.ac", "src/parser.py",
])
def test_rejects_protected_or_non_source_paths(path: str) -> None:
    v = check_patch(diff_for(path))
    assert not v.accepted, path


def test_rejects_rename_deletion_mode_and_symlink() -> None:
    rename = "diff --git a/a.c b/b.c\nsimilarity index 100%\nrename from a.c\nrename to b.c\n"
    delete = "diff --git a/a.c b/a.c\ndeleted file mode 100644\n--- a/a.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n"
    mode = "diff --git a/a.c b/a.c\nold mode 100644\nnew mode 100755\n"
    link = ("diff --git a/l.c b/l.c\nnew file mode 120000\n--- /dev/null\n+++ b/l.c\n"
            "@@ -0,0 +1 @@\n+/etc/passwd\n")
    for text in (rename, delete, mode, link):
        assert not check_patch(text).accepted


def test_new_source_file_allowed_by_default() -> None:
    new = "diff --git a/src/n.c b/src/n.c\nnew file mode 100644\n--- /dev/null\n+++ b/src/n.c\n@@ -0,0 +1 @@\n+int a;\n"
    assert check_patch(new).accepted
    assert not check_patch(new, policy=PathPolicy(allow_new_files=False)).accepted


def test_hidden_header_inside_miscounted_hunk_rejected() -> None:
    text = ("--- a/src/ok.c\n+++ b/src/ok.c\n@@ -1,3 +1,3 @@\n-a\n"
            "--- a/build.sh\n+++ b/build.sh\n")
    v = check_patch(text)
    assert not v.accepted


def test_benchmark_excludes_injected(tmp_path: Path, monkeypatch) -> None:
    v = check_patch(diff_for("src/special.c"), benchmark_excludes=["src/special.c"])
    assert not v.accepted and any("benchmark-excluded" in r for r in v.reasons)
    f = tmp_path / "excl.txt"
    f.write_text("# comment\nsrc/gen/**\n\n")
    monkeypatch.setenv("TEAM_PATCHER_EXCLUDE_FILE", str(f))
    globs = load_benchmark_excludes()
    assert globs == ["src/gen/*"]
    assert not check_patch(diff_for("src/gen/tbl.c"), benchmark_excludes=globs).accepted


def test_repo_root_symlink_escape(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "evil").symlink_to(outside)
    assert check_patch(diff_for("src/ok.c"), repo_root=repo).accepted
    assert not check_patch(diff_for("evil/x.c"), repo_root=repo).accepted
