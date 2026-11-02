import re
import threading
from dataclasses import dataclass

TIMEOUT_SECONDS = 1.5
TEST_N = 5000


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


def _time_match(compiled: re.Pattern, text: str, timeout: float) -> bool:
    done = threading.Event()

    def _run():
        try:
            compiled.search(text)
        finally:
            done.set()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return not done.wait(timeout=timeout)


def check_pattern(
    pattern: str, timeout: float = TIMEOUT_SECONDS, n: int = TEST_N
) -> TimingResult:
    try:
        compiled = re.compile(pattern)
    except re.error:
        return TimingResult(vulnerable=False, attack_string=None)

    for shape_name, text in _attack_shapes(n).items():
        if _time_match(compiled, text, timeout):
            return TimingResult(vulnerable=True, attack_string=text, shape=shape_name)

    return TimingResult(vulnerable=False, attack_string=None)
