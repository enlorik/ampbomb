import json
import re
import shutil
import string
import subprocess
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

_VENDOR_BIN = (
    Path(__file__).resolve().parents[2]
    / "vendor"
    / "node"
    / "node_modules"
    / "redos-detector"
    / "bin.js"
)
_SOURCE_RE = re.compile(r'"source":"([^"]+)"')
_DEFAULT_ATTACK_CHAR = "a"
DEFAULT_TIMEOUT = 5.0

# JS-style regex-literal flag characters mapped to the matching redos-detector
# CLI switch. "g" and "y" don't change what a single match attempt scores, so
# they're intentionally left unmapped.
_FLAG_TO_CLI_ARG = {
    "i": "--caseInsensitive",
    "s": "--dotAll",
    "m": "--multiLine",
    "u": "--unicode",
}


class AutomataUnavailable(Exception):
    """Raised when the vendored redos-detector tool can't be invoked at all."""


@dataclass
class AutomataResult:
    vulnerable: bool
    attack_string: str | None
    score: object = None


def _decode_trail_token(token: str) -> str:
    try:
        return json.loads(f'"{token}"')
    except json.JSONDecodeError:
        return token


def _char_matching_token(token: str) -> str | None:
    # A trail token is either a literal character or a regex atom (character
    # class, escape like \d/\w) that the engine matched against. Treat short
    # literals as literal text and everything else as a regex fragment, then
    # find a real character that satisfies it — repeating a character the
    # fragment doesn't accept (e.g. "a" against [0-9]) produces an attack
    # string that fails to match at all, so it never exercises the backtrack.
    fragment = token if len(token) > 1 else re.escape(token)
    try:
        compiled = re.compile(fragment)
    except re.error:
        return None
    for char in string.printable:
        if compiled.fullmatch(char):
            return char
    return None


def _synthesize_attack_string(raw_stdout: str) -> str:
    tokens = [_decode_trail_token(t) for t in _SOURCE_RE.findall(raw_stdout)]
    for token, _count in Counter(tokens).most_common():
        char = _char_matching_token(token)
        if char:
            return char * 40 + "!"
    return _DEFAULT_ATTACK_CHAR * 40 + "!"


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
    if not _VENDOR_BIN.exists():
        raise AutomataUnavailable(f"vendored redos-detector not found at {_VENDOR_BIN}")

    # redos-detector treats an unanchored pattern as "could match starting
    # anywhere" by downgrading it to a `[^]*?` + pattern search. That
    # downgrade models the any-position prefix as ambiguous with whatever the
    # pattern itself can match, which produces false "infinite score"
    # verdicts for perfectly ordinary nested-quantifier-with-disjoint-
    # separator patterns like `(\d+-)+\d+` when they're actually used
    # anchored (re.match/re.fullmatch). Anchoring at `^` ourselves skips that
    # downgrade and scores the pattern's own structure, which still correctly
    # flags genuine cases like `(a+)+$`. Callers that know the pattern is
    # reached through a genuinely unanchored search (re.search et al, where
    # the any-position retry is real behavior, not a modeling artifact) pass
    # anchor=False to preserve that.
    target = pattern
    if full_match:
        # re.fullmatch requires the *entire* input to match, not just a
        # prefix - anchoring at ^ alone (like plain re.match) still lets
        # redos-detector treat anything after the pattern as optional
        # trailing input, which can hide a real vulnerability that only
        # shows up once the end of the string is actually pinned down too.
        target = f"^(?:{pattern})$"
    elif anchor and not pattern.startswith("^"):
        target = f"^(?:{pattern})"

    cli_args = [_FLAG_TO_CLI_ARG[f] for f in flags if f in _FLAG_TO_CLI_ARG]

    # redos-detector's CLI calls process.exit() right after printing its
    # result, and Node's stdout is a non-blocking async stream when it's a
    # pipe - exit() doesn't wait for pending writes to flush, so a large
    # trail dump can get truncated before it ever reaches us (confirmed:
    # ^(x|xx)+$ reliably truncates through capture_output's pipe). Writing
    # to a regular file instead sidesteps the race entirely, since file
    # writes on that fd are synchronous.
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as out_file:
        out_path = Path(out_file.name)
    try:
        with out_path.open("wb") as out_handle:
            subprocess.run(
                [node, str(_VENDOR_BIN), "check", "--json", *cli_args, target],
                stdout=out_handle,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        stdout = out_path.read_text(errors="replace")
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        # A pattern containing an actual NUL character is valid regex
        # source (Node itself accepts it), but subprocess.run() can't pass
        # it through argv - it raises ValueError ("embedded null byte")
        # instead of running at all, same as the ARG_MAX/E2BIG OSError
        # case below. One such literal must leave the pattern unconfirmed,
        # not abort the whole scan.
        raise AutomataUnavailable(f"failed to invoke redos-detector: {exc}") from exc
    finally:
        out_path.unlink(missing_ok=True)

    stdout = stdout.strip()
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
