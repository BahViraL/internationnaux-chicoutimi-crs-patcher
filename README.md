# team-patcher

Team-owned C/C++ vulnerability-patching CRS for CRC@CSAW. It is derived from
`crs/crs-patcher-claude-code`, whose source is left unchanged as a baseline.

Changes from the baseline:

- The Claude Code agent writes candidate `.diff` files to a private
  `<work_dir>/candidate-patches` directory, never to `/patches`.
- Before the agent starts, `agents/root_cause.py` and `agents/context_builder.py`
  write deterministic evidence (`rca/rca.json`, `context/context.md`).
- `agents/team_patcher.py::PatchGate` validates each candidate in order: diff
  format and forbidden paths, then `libCRS apply-patch-build`, then `libCRS run-pov`
  with the `rebuild_id` for every PoV, then `libCRS apply-patch-test`. Test
  results are classified as `passed`, `failed`, `not_available` or `unverified`.
- Exactly one accepted diff is written into `/patches` as a normal file and
  submitted through libCRS.

Configuration uses `TEAM_PATCHER_*` environment variables (see
`agents/team_patcher.py::PatcherConfig`). Prompts, rules and schemas are read
from `TEAM_PATCHER_HOME` (`/opt/team-patcher` in the image).

The full design and policies are in
[`README_TEAM_CRS.md`](../../README_TEAM_CRS.md).

Run the unit tests (no Docker, credentials or network needed):

```bash
cd crs/team-patcher && python3 -m pytest -q
```
