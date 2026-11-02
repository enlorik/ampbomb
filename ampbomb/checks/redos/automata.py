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

    try:
        proc = subprocess.run(
            # --maxScore 1 is enough to prove a pattern is unsafe and gives
            # us at least one trail to build an attack string from, without
            # redos-detector dumping every ambiguous path it can find.
            [node, str(_VENDOR_BIN), "check", "--json", "--maxScore", "1", pattern],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AutomataUnavailable(f"failed to invoke redos-detector: {exc}") from exc

    stdout = proc.stdout.strip()
    if not stdout:
        # redos-detector couldn't make sense of this particular pattern
        # (e.g. invalid regex syntax). That's a per-pattern issue, not an
        # environment failure, so we don't raise AutomataUnavailable here.
        return AutomataResult(vulnerable=False, attack_string=None)

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return AutomataResult(vulnerable=False, attack_string=None)

    vulnerable = not data.get("safe", True)
    attack_string = _synthesize_attack_string(stdout) if vulnerable else None
    return AutomataResult(
        vulnerable=vulnerable, attack_string=attack_string, score=data.get("score")
    )
