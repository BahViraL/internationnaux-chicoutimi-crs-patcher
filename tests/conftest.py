"""Stub libCRS so patcher can be imported outside Docker."""
import sys
from types import ModuleType, SimpleNamespace

# Create minimal libCRS stub before patcher is imported.
libCRS = ModuleType("libCRS")
libCRS.base = ModuleType("libCRS.base")
libCRS.base.DataType = SimpleNamespace(PATCH="patch", POV="pov", DIFF="diff", SEED="seed", BUG_CANDIDATE="bug_candidate")
libCRS.base.SourceType = SimpleNamespace(REPO="repo", TARGET_SOURCE="target_source")
libCRS.cli = ModuleType("libCRS.cli")
libCRS.cli.main = ModuleType("libCRS.cli.main")
libCRS.cli.main.init_crs_utils = lambda: None

sys.modules["libCRS"] = libCRS
sys.modules["libCRS.base"] = libCRS.base
sys.modules["libCRS.cli"] = libCRS.cli
sys.modules["libCRS.cli.main"] = libCRS.cli.main

# Make the package root (patcher.py, agents/) importable for every test module.
import sys as _sys
from pathlib import Path as _Path

_PKG_ROOT = _Path(__file__).resolve().parents[1]
if str(_PKG_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_PKG_ROOT))
