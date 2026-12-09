import re
import subprocess
import sys
from dataclasses import dataclass

TIMEOUT_SECONDS = 1.5
TEST_N = 5000

# recheck reports a polynomial degree for non-exponential vulnerable
# patterns. A quadratic-or-worse pattern can need a bigger input and more
# wall-clock time than the flat defaults above before it actually blows up
# in practice, so a degree at or above this threshold gets bumped to a
# second, larger budget - bounded to two tiers rather than scaling
# unboundedly with the degree value itself.
_SCALED_DEGREE_THRESHOLD = 2
_SCALED_TIMEOUT_SECONDS = 3.0
_SCALED_TEST_N = 20000

# JS-style regex-literal flag characters mapped to the equivalent Python `re`
# flag. "g"/"y"/"u" don't have a meaningful equivalent for a single
# re.search() call, so they're intentionally left unmapped.
_FLAG_TO_RE_FLAG = {
    "i": re.IGNORECASE,
    "s": re.DOTALL,
    "m": re.MULTILINE,
}

# A catastrophic match holds the GIL for its entire duration (CPython's re
# engine never yields it), so a thread racing it against a timer never gets
# scheduled to notice the timeout. Running the match in a subprocess is what
# actually lets us enforce a hard, killable timeout.
_WORKER = "import re, sys; re.search(sys.argv[1], sys.argv[2], int(sys.argv[3]))"


def _flags_to_int(flags: str) -> int:
    value = 0
    for char in flags:
        value |= _FLAG_TO_RE_FLAG.get(char, 0)
    return value


def _normalize_for_python_engine(pattern: str) -> str:
    # `[^]` ("negated empty class") is a common JS idiom for "match any
    # character including newlines" - Python's `[^]` isn't a negated-empty
    # class at all (an unescaped `]` right after `[^` is a literal `]`
    # inside the class, so this parses as an unterminated/different class
    # instead), so confirming a JS-sourced pattern verbatim against Python's
    # `re` either errors out or tests the wrong thing. `[\s\S]` is Python's
    # exact equivalent (every whitespace or non-whitespace character, i.e.
    # everything) - substituting it keeps confirmation meaningful for this
    # one well-known cross-engine idiom without attempting full JS-regex
    # translation.
    return pattern.replace("[^]", r"[\s\S]")


@dataclass
class TimingResult:
    vulnerable: bool
    attack_string: str | None
    shape: str | None = None


def _non_ascii_literals(pattern: str) -> list[str]:
    # A class like \w means different things in different engines (Python's
    # is Unicode-aware; plenty of others are ASCII-only), so a pattern that
    # pairs \w with a literal non-ASCII character can only blow up on that
    # specific character - "a"/"ab" never exercise the ambiguity at all.
    seen: list[str] = []
    for char in pattern:
        if ord(char) > 127 and char not in seen:
            seen.append(char)
    return seen


def _attack_shapes(pattern: str, n: int) -> dict[str, str]:
    shapes = {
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
    for char in _non_ascii_literals(pattern):
        shapes[f"non_ascii_literal_{char!r}"] = char * n + "!"
    return shapes


def _times_out(pattern: str, text: str, re_flags: int, timeout: float) -> bool:
    try:
        subprocess.run(
            [sys.executable, "-c", _WORKER, pattern, text, str(re_flags)],
            timeout=timeout,
            capture_output=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return True
    except (OSError, ValueError):
        # A pattern long enough to push argv+envp past the kernel's ARG_MAX
        # raises OSError (E2BIG) instead of running at all, and a pattern
        # containing an actual NUL character raises ValueError ("embedded
        # null byte") since argv can't carry one. Both are real regexes a
        # scan can legitimately encounter, so treat invocation failure as
        # inconclusive rather than letting one source literal abort the
        # whole scan.
        return False
    return False


def _scaled_budget(timeout: float, n: int, degree: int | None) -> tuple[float, int]:
    if degree is not None and degree >= _SCALED_DEGREE_THRESHOLD:
        return max(timeout, _SCALED_TIMEOUT_SECONDS), max(n, _SCALED_TEST_N)
    return timeout, n


def confirm_attack_string(
    pattern: str,
    attack_string: str,
    flags: str = "",
    timeout: float = TIMEOUT_SECONDS,
    degree: int | None = None,
) -> bool:
    """Replay a specific reported attack string against the real engine.

    An automata-based verifier reasons about the pattern in the abstract and
    can report an attack string that looks exploitable on paper but never
    actually drives the real engine into catastrophic backtracking (e.g. an
    anchor the verifier didn't account for cuts the search short in
    practice). Treat its "vulnerable" verdict as a hypothesis, not a fact,
    until this confirms the exact string it handed back actually times out.

    `degree` is the verifier's reported polynomial degree, if any - a
    quadratic-or-worse pattern can need more wall-clock time than the flat
    default before the same attack string actually times out.
    """
    pattern = _normalize_for_python_engine(pattern)
    re_flags = _flags_to_int(flags)
    try:
        re.compile(pattern, re_flags)
    except (re.error, RecursionError, OverflowError):
        return False
    timeout, _ = _scaled_budget(timeout, TEST_N, degree)
    return _times_out(pattern, attack_string, re_flags, timeout)


def check_pattern(
    pattern: str,
    timeout: float = TIMEOUT_SECONDS,
    n: int = TEST_N,
    flags: str = "",
    degree: int | None = None,
) -> TimingResult:
    pattern = _normalize_for_python_engine(pattern)
    re_flags = _flags_to_int(flags)
    try:
        re.compile(pattern, re_flags)
    except (re.error, RecursionError, OverflowError):
        # A pattern with hundreds of nested groups can blow CPython's own
        # compile-time recursion limit, and a repetition count like
        # {4294967296} is syntactically valid but too large for re to
        # represent (OverflowError) - neither is a syntax error, but both
        # are real patterns a scan can hit, so leave the pattern
        # unconfirmed rather than aborting the whole scan.
        return TimingResult(vulnerable=False, attack_string=None)

    timeout, n = _scaled_budget(timeout, n, degree)

    for shape_name, text in _attack_shapes(pattern, n).items():
        if _times_out(pattern, text, re_flags, timeout):
            return TimingResult(vulnerable=True, attack_string=text, shape=shape_name)

    return TimingResult(vulnerable=False, attack_string=None)
