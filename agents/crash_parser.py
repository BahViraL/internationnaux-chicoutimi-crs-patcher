"""Parse sanitizer and libFuzzer output into structured crash records.

The same file ships in team-finder and team-patcher. ``tests/test_shared_copies.py``
keeps the two copies identical.

The crash signature built here is only an internal deduplication key. It does
not match CRC-Evaluate's CPV identity and must not be treated as one.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from typing import Any, Optional

SIGNATURE_VERSION = "v2"
DEFAULT_SIGNATURE_DEPTH = 3

_SANITIZERS = (
    "AddressSanitizer",
    "LeakSanitizer",
    "MemorySanitizer",
    "ThreadSanitizer",
    "UndefinedBehaviorSanitizer",
)
_ERROR_RE = re.compile(
    r"^(?:==\d+==\s*)?ERROR:\s*(?P<san>" + "|".join(_SANITIZERS) + r"):\s*(?P<msg>.*?)\s*$"
)
_LIBFUZZER_RE = re.compile(r"^(?:==\d+==\s*)?ERROR:\s*libFuzzer:\s*(?P<msg>.*?)\s*$")
_UBSAN_RE = re.compile(
    r"^(?P<file>[^\s:]+):(?P<line>\d+):(?P<col>\d+):\s*runtime error:\s*(?P<msg>.*?)\s*$"
)
_ACCESS_RE = re.compile(r"^(?P<kind>READ|WRITE) of size (?P<size>\d+) at ")
_SUMMARY_RE = re.compile(r"^SUMMARY:\s*(?P<tool>\w+Sanitizer|libFuzzer):\s*(?P<text>.*?)\s*$")
_FRAME_RE = re.compile(r"^\s*#(?P<idx>\d+)\s+(?P<pc>0x[0-9a-fA-F]+)(?:\s+(?P<rest>.*?))?\s*$")
_MODULE_RE = re.compile(r"^(?P<before>.*?)\s*\((?P<module>[^()\s]+?)\+0x[0-9a-fA-F]+\)$")
_BUILD_ID_RE = re.compile(r"\s*\(BuildId:\s*[0-9a-fA-F]+\)\s*$")
_LOCATION_RE = re.compile(r"^(?P<before>.*?)\s+(?P<file>\S+?):(?P<line>\d+)(?::(?P<col>\d+))?$")

# Frames from the sanitizer runtime, libFuzzer or libc are skipped when
# building the crash state.
_NOISE_FUNCTION_PREFIXES = (
    "__asan", "__lsan", "__msan", "__tsan", "__ubsan", "__sanitizer", "__interceptor_",
    "___interceptor_", "__interception", "fuzzer::", "__libc_start", "_start",
    "__GI_", "__memcpy", "__memmove", "__memset", "__strlen", "__strcpy",
)
_NOISE_PATH_MARKERS = (
    "compiler-rt/", "/llvm-project/", "libfuzzer/", "/sanitizer_common/", "/asan/",
)
_NOISE_MODULE_RE = re.compile(r"/(?:libc|libm|libpthread|libdl|ld-linux)[^/]*\.so")
_HARNESS_FUNCTIONS = ("LLVMFuzzerTestOneInput",)


@dataclass
class StackFrame:
    index: int
    pc: Optional[str] = None
    function: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    module: Optional[str] = None

    def is_noise(self) -> bool:
        fn = self.function or ""
        if not fn:
            return True
        if fn.startswith(_NOISE_FUNCTION_PREFIXES):
            return True
        path = (self.file or "").lower()
        if any(marker in path for marker in _NOISE_PATH_MARKERS):
            return True
        if self.module and not self.file and _NOISE_MODULE_RE.search(self.module):
            return True
        return False


@dataclass
class CrashReport:
    sanitizer: Optional[str]
    bug_type: Optional[str]
    is_crash: bool
    access_type: Optional[str] = None
    access_size: Optional[int] = None
    summary: Optional[str] = None
    error_line: Optional[str] = None
    frames: list[StackFrame] = field(default_factory=list)
    crash_state: list[str] = field(default_factory=list)
    signature: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _slug(text: str, max_words: int = 4) -> str:
    words = re.findall(r"[A-Za-z0-9]+", text.lower())[:max_words]
    return "-".join(words) or "unknown"


def classify_error_message(sanitizer: str, message: str) -> str:
    """Derive a short bug-type label from a sanitizer ERROR message."""
    msg = message.strip()
    lowered = msg.lower()
    if sanitizer == "LeakSanitizer" or lowered.startswith("detected memory leaks"):
        return "memory-leak"
    if lowered.startswith("attempting double-free"):
        return "double-free"
    if lowered.startswith("attempting free on address which was not malloc"):
        return "bad-free"
    if lowered.startswith("requested allocation size"):
        return "allocation-size-too-big"
    if lowered.startswith("allocator is out of memory") or lowered.startswith("out of memory"):
        return "out-of-memory"
    first = re.split(r"[\s:(]", msg, maxsplit=1)[0]
    return first or "unknown"


def _parse_frame(line: str) -> Optional[StackFrame]:
    m = _FRAME_RE.match(line)
    if not m:
        return None
    frame = StackFrame(index=int(m.group("idx")), pc=m.group("pc"))
    rest = _BUILD_ID_RE.sub("", (m.group("rest") or "").strip())
    if rest.startswith("in "):
        rest = rest[3:].strip()
    elif rest.startswith("("):
        # "#0 0x... (/lib/x86_64-linux-gnu/libc.so.6+0x1234)" has no function name.
        mm = _MODULE_RE.match(rest)
        if mm:
            frame.module = mm.group("module")
        return frame
    if not rest:
        return frame
    mm = _MODULE_RE.match(rest)
    if mm:
        frame.module = mm.group("module")
        rest = mm.group("before").strip()
    else:
        ml = _LOCATION_RE.match(rest)
        if ml:
            frame.file = ml.group("file")
            frame.line = int(ml.group("line"))
            frame.column = int(ml.group("col")) if ml.group("col") else None
            rest = ml.group("before").strip()
    frame.function = rest or None
    return frame


def _normalize_function(name: str) -> str:
    # Drop C++ argument lists so overloads that print differently still match.
    name = re.sub(r"\(.*\)\s*(?:const)?$", "", name.strip())
    return name.strip()


def crash_state(frames: list[StackFrame], depth: int = DEFAULT_SIGNATURE_DEPTH) -> list[str]:
    """Return up to ``depth`` project frames formatted as ``function@basename``.

    The first (crash-site) frame also carries its line number: distinct bugs in
    the same function crash at different lines. CRSBench ground truth has
    benchmarks with five CPVs in one function (afc-shadowsocks-full-01). Inputs
    that trigger the same bug crash at the same line in the same build, so
    deduplication still works. Columns are ignored.
    """
    meaningful = [f for f in frames if not f.is_noise()]
    non_harness = [f for f in meaningful if (f.function or "") not in _HARNESS_FUNCTIONS]
    chosen = non_harness or meaningful
    out = []
    for i, frame in enumerate(chosen[:depth]):
        where = PurePosixPath(frame.file).name if frame.file else (
            PurePosixPath(frame.module).name if frame.module else "")
        line = f":{frame.line}" if i == 0 and frame.file and frame.line else ""
        out.append(f"{_normalize_function(frame.function or '?')}@{where}{line}")
    return out


def compute_signature(sanitizer: Optional[str], bug_type: Optional[str], state: list[str]) -> str:
    """Stable internal crash signature: SHA-256 over sanitizer, bug type and crash state."""
    material = "|".join([SIGNATURE_VERSION, sanitizer or "", bug_type or "", *state])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def parse_sanitizer_output(text: str, *, depth: int = DEFAULT_SIGNATURE_DEPTH) -> Optional[CrashReport]:
    """Parse sanitizer/libFuzzer output.

    Returns ``None`` if the text contains no recognizable crash report. Only the
    first stack trace (the crash site) is kept. Later "freed by" or "allocated
    by" stacks are ignored.
    """
    if not text:
        return None
    lines = text.splitlines()
    sanitizer: Optional[str] = None
    bug_type: Optional[str] = None
    error_line: Optional[str] = None
    access_type: Optional[str] = None
    access_size: Optional[int] = None
    summary: Optional[str] = None
    libfuzzer_msg: Optional[str] = None
    ubsan_hit: Optional[re.Match[str]] = None
    frames: list[StackFrame] = []
    in_first_stack = False
    first_stack_done = False
    start_index = 0

    for i, line in enumerate(lines):
        m = _ERROR_RE.match(line.strip())
        if m and sanitizer is None:
            sanitizer = m.group("san")
            bug_type = classify_error_message(sanitizer, m.group("msg"))
            error_line = line.strip()
            start_index = i
            break
    if sanitizer is None:
        for i, line in enumerate(lines):
            mu = _UBSAN_RE.match(line.strip())
            if mu:
                ubsan_hit = mu
                sanitizer = "UndefinedBehaviorSanitizer"
                bug_type = "ubsan-" + _slug(mu.group("msg"))
                error_line = line.strip()
                start_index = i
                break
    for line in lines:
        ml = _LIBFUZZER_RE.match(line.strip())
        if ml:
            libfuzzer_msg = ml.group("msg")
            break
    if sanitizer is None and libfuzzer_msg is not None:
        sanitizer = "libFuzzer"
        bug_type = _slug(libfuzzer_msg, max_words=3)
        error_line = f"ERROR: libFuzzer: {libfuzzer_msg}"

    if sanitizer is None:
        return None

    for line in lines[start_index:]:
        stripped = line.strip()
        ma = _ACCESS_RE.match(stripped)
        if ma and access_type is None:
            access_type = ma.group("kind")
            access_size = int(ma.group("size"))
        ms = _SUMMARY_RE.match(stripped)
        if ms and summary is None:
            summary = ms.group("text")
        if first_stack_done:
            continue
        frame = _parse_frame(line)
        if frame is None:
            if in_first_stack and not stripped:
                first_stack_done = True
            continue
        if frame.index == 0 and in_first_stack:
            first_stack_done = True
            continue
        in_first_stack = True
        frames.append(frame)

    if ubsan_hit is not None and not frames:
        frames.append(StackFrame(index=0, function="<ubsan-location>", file=ubsan_hit.group("file"),
                                 line=int(ubsan_hit.group("line")), column=int(ubsan_hit.group("col"))))

    state = crash_state(frames, depth)
    report = CrashReport(
        sanitizer=sanitizer,
        bug_type=bug_type,
        is_crash=True,
        access_type=access_type,
        access_size=access_size,
        summary=summary,
        error_line=error_line,
        frames=frames,
        crash_state=state,
    )
    report.signature = compute_signature(sanitizer, bug_type, state)
    return report
