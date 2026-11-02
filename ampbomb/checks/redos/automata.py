import json
import re
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

_VENDOR_BIN = (
    Path(__file__).resolve().parents[3]
    / "vendor"
    / "node"
    / "node_modules"
    / "redos-detector"
    / "bin.js"
)
_SOURCE_RE = re.compile(r'"source":"([^"]+)"')
_DEFAULT_ATTACK_CHAR = "a"
DEFAULT_TIMEOUT = 5.0


class AutomataUnavailable(Exception):
    """Raised when the vendored redos-detector tool can't be invoked at all."""


@dataclass
class AutomataResult:
    vulnerable: bool
    attack_string: str | None
    score: object = None


def _synthesize_attack_string(raw_stdout: str) -> str:
    # Pick the shortest single-character literal the trail matched against —
    # that's the token actually driving the backtracking blowup. Multi-char
    # tokens (character classes, escapes like \w) aren't literal text, so
    # they're not useful to repeat; fall back to a generic character instead.
    tokens = [t for t in _SOURCE_RE.findall(raw_stdout) if len(t) == 1]
    char = Counter(tokens).most_common(1)[0][0] if tokens else _DEFAULT_ATTACK_CHAR
    return char * 40 + "!"


def check_pattern(pattern: str, timeout: float = DEFAULT_TIMEOUT) -> AutomataResult:
    node = shutil.which("node")
    if not node:
        raise AutomataUnavailable("node is not available on PATH")
    if not _VENDOR_BIN.exists():
        raise AutomataUnavailable(f"vendored redos-detector not found at {_VENDOR_BIN}")

    # redos-detector treats an unanchored pattern as "could match starting
    # anywhere" by downgrading it to a `[^]*?` + pattern search. That
    # downgrade models the any-position prefix as ambiguous with whatever the
    # pattern itself can match, which produces false "infinite score"
    # verdicts for perfectly ordinary nested-quantifier-with-disjoint-
    # separator patterns like `(\d+-)+\d+` — confirmed safe (sub-millisecond
    # on adversarial input) against the real engine, but flagged unsafe at
    # any maxScore because the downgraded prefix, not the pattern, is what's
    # ambiguous. Anchoring at `^` ourselves skips that downgrade entirely and
    # scores the pattern's own structure, which still correctly flags
    # genuine cases like `(a+)+$`.
    anchored = pattern if pattern.startswith("^") else f"^(?:{pattern})"

    try:
        proc = subprocess.run(
            [node, str(_VENDOR_BIN), "check", "--json", anchored],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AutomataUnavailable(f"failed to invoke redos-detector: {exc}") from exc

    stdout = proc.stdout.strip()
    if not stdout:
        # Most likely the pattern itself is invalid regex syntax and
        # redos-detector couldn't parse it at all. timing.py's re.compile()
        # will hit the same wall and correctly call it not vulnerable, so
        # routing this through the same fallback as a hard automata failure
        # gets the right answer either way.
        raise AutomataUnavailable(f"redos-detector produced no output for: {pattern!r}")

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        # The trail dump got cut off mid-JSON (large/pathological patterns
        # can produce more trail data than is safe to buffer). Treating this
        # as "safe" would be a silent false negative on exactly the patterns
        # most likely to be genuinely dangerous, so defer to the timing
        # fallback instead, which measures the real thing directly.
        raise AutomataUnavailable(
            f"redos-detector output could not be parsed for: {pattern!r}"
        ) from exc

    vulnerable = not data.get("safe", True)
    attack_string = _synthesize_attack_string(stdout) if vulnerable else None
    return AutomataResult(
        vulnerable=vulnerable, attack_string=attack_string, score=data.get("score")
    )
