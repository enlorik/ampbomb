import re
import subprocess
import sys
from dataclasses import dataclass

TIMEOUT_SECONDS = 1.5
TEST_N = 5000

# A catastrophic match holds the GIL for its entire duration (CPython's re
# engine never yields it), so a thread racing it against a timer never gets
# scheduled to notice the timeout. Running the match in a subprocess is what
# actually lets us enforce a hard, killable timeout.
_WORKER = "import re, sys; re.search(sys.argv[1], sys.argv[2])"


@dataclass
class TimingResult:
    vulnerable: bool
    attack_string: str | None
    shape: str | None = None


def _attack_shapes(n: int) -> dict[str, str]:
    return {
        # Matches cleanly — cheap for most engines, but still catastrophic
        # for patterns whose ambiguity blows up even on success.
        "repeated_no_match": "a" * n,
        # Forces the engine to exhaust every backtracking path before it can
        # report failure — this is the shape that actually triggers classic
        # patterns like (a+)+$.
        "repeated_trailing_suffix": "a" * n + "!",
        # Catches alternation-driven blowups that a single repeated
        # character won't exercise.
        "two_char_alternation": "ab" * n,
    }


def _times_out(pattern: str, text: str, timeout: float) -> bool:
    try:
        subprocess.run(
            [sys.executable, "-c", _WORKER, pattern, text],
            timeout=timeout,
            capture_output=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return True
    return False


def check_pattern(
    pattern: str, timeout: float = TIMEOUT_SECONDS, n: int = TEST_N
) -> TimingResult:
    try:
        re.compile(pattern)
    except re.error:
        return TimingResult(vulnerable=False, attack_string=None)

    for shape_name, text in _attack_shapes(n).items():
        if _times_out(pattern, text, timeout):
            return TimingResult(vulnerable=True, attack_string=text, shape=shape_name)

    return TimingResult(vulnerable=False, attack_string=None)
