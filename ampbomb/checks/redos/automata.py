import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

_VENDOR_DIR = Path(__file__).resolve().parents[2] / "vendor" / "node"
_CLI_SCRIPT = _VENDOR_DIR / "recheck-cli.mjs"
DEFAULT_TIMEOUT = 5.0

# recheck's own `check()` takes native JS RegExp flags directly - no CLI
# switch translation needed, unlike redos-detector. "g"/"y" don't change
# what a single match attempt scores, so they're intentionally left out
# here, same as before.
_SUPPORTED_FLAGS = frozenset("ismu")


class AutomataUnavailable(Exception):
    """Raised when the vendored recheck tool can't be invoked at all."""


@dataclass
class AutomataResult:
    vulnerable: bool
    attack_string: str | None
    score: object = None
    # Which of recheck's two checkers produced this verdict. "automaton"
    # verdicts come with an attack string recheck has already built from the
    # NFA structure and runtime-verified against the real engine itself, so
    # check.py can trust them directly. "fuzz" is recheck's own fallback for
    # syntax its automaton checker can't analyze (backreferences,
    # lookaround) - it's a weaker proof, so those verdicts still go through
    # check.py's existing confirm-then-fallback-then-downgrade path.
    source: str = "automaton"
    # Polynomial degree, only set when complexity.type == "polynomial".
    # Exponential verdicts and fuzz-sourced verdicts leave this None.
    degree: int | None = None


def check_pattern(
    pattern: str,
    timeout: float = DEFAULT_TIMEOUT,
    anchor: bool = True,
    flags: str = "",
    full_match: bool = False,
) -> AutomataResult:
    node = shutil.which("node")
    if not node:
        raise AutomataUnavailable("node is not available on PATH")
    if not _CLI_SCRIPT.exists():
        raise AutomataUnavailable(f"vendored recheck CLI not found at {_CLI_SCRIPT}")

    # See check_pattern's historical note (still true under recheck): an
    # unanchored pattern can only be scored as "could match starting
    # anywhere", which would flag perfectly ordinary nested-quantifier-with-
    # disjoint-separator patterns like `(\d+-)+\d+` when they're actually
    # used anchored (re.match/re.fullmatch). Anchoring at `^` ourselves
    # scores the pattern's own structure instead. Callers that know the
    # pattern is reached through a genuinely unanchored search (re.search et
    # al) pass anchor=False to preserve that real any-position retry.
    target = pattern
    if full_match:
        # re.fullmatch pins down the end of the string too, not just the
        # start - anchoring at ^ alone still lets trailing input look
        # optional, which can hide a real vulnerability that only shows up
        # once the end is pinned down as well.
        target = f"^(?:{pattern})$"
    elif anchor and not pattern.startswith("^"):
        target = f"^(?:{pattern})"

    cli_flags = "".join(f for f in flags if f in _SUPPORTED_FLAGS)

    # recheck's own `timeout` param (ms) lets it report a clean
    # "status": "unknown" / "error": {"kind": "timeout"} JSON instead of
    # racing the outer subprocess timeout, which would otherwise kill the
    # process mid-write - same stdout-flush race that redos-detector's CLI
    # had, see the tempfile write below.
    internal_timeout_ms = max(int(timeout * 1000) - 500, 500)

    # Node's stdout is a non-blocking async stream when it's a pipe, and a
    # killed/exiting process doesn't wait for pending writes to flush - a
    # large trail dump can get truncated before it ever reaches us.
    # Writing to a regular file instead sidesteps the race, since file
    # writes on that fd are synchronous.
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as out_file:
        out_path = Path(out_file.name)
    try:
        with out_path.open("wb") as out_handle:
            subprocess.run(
                [node, str(_CLI_SCRIPT), target, cli_flags, str(internal_timeout_ms)],
                stdout=out_handle,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        stdout = out_path.read_text(errors="replace")
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        # A pattern containing an actual NUL character is valid regex
        # source, but subprocess.run() can't pass it through argv - it
        # raises ValueError ("embedded null byte") instead of running at
        # all, same as the ARG_MAX/E2BIG OSError case below. One such
        # literal must leave the pattern unconfirmed, not abort the whole
        # scan.
        raise AutomataUnavailable(f"failed to invoke recheck: {exc}") from exc
    finally:
        out_path.unlink(missing_ok=True)

    stdout = stdout.strip()
    if not stdout:
        raise AutomataUnavailable(f"recheck produced no output for: {pattern!r}")

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AutomataUnavailable(
            f"recheck output could not be parsed for: {pattern!r}"
        ) from exc

    status = data.get("status")
    if status == "unknown":
        # recheck couldn't reach a verdict at all (its own internal timeout,
        # or a syntax it rejects outright). Defer to the timing fallback,
        # which measures the real engine directly, rather than silently
        # calling this safe.
        raise AutomataUnavailable(
            f"recheck returned status=unknown for: {pattern!r} ({data.get('error')})"
        )

    checker = data.get("checker") or "fuzz"
    source = "automaton" if checker == "automaton" else "fuzz"

    vulnerable = status == "vulnerable"
    attack_string = None
    degree = None
    complexity = data.get("complexity")
    if vulnerable:
        attack = data.get("attack") or {}
        attack_string = attack.get("string")
        if complexity and complexity.get("type") == "polynomial":
            degree = complexity.get("degree")

    return AutomataResult(
        vulnerable=vulnerable,
        attack_string=attack_string,
        score=complexity,
        source=source,
        degree=degree,
    )
