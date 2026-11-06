import re
from dataclasses import dataclass
from pathlib import Path

EXT_TO_LANG = {
    ".py": "python",
    ".js": "js",
    ".ts": "js",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".java": "java",
}
SCAN_EXTS = frozenset(EXT_TO_LANG)

# Methods that search for a match starting at an arbitrary position, rather
# than being pinned to the start of the string. Patterns reached through
# these need the real (unanchored) search semantics preserved during
# confirmation, since the "could start matching anywhere" behavior is itself
# part of what makes some patterns slow.
_PY_UNANCHORED_METHODS = frozenset({"search", "findall", "finditer", "sub", "split"})

# Every quoted-literal body below follows the same "ordinary char" branch
# excludes `\` (not just the delimiter) so it never overlaps with the
# "escaped char" (`\\.`) branch - each position has exactly one way to be
# consumed, so the body can be unbounded (`+?`) without the engine ever
# needing to backtrack and try the other branch on a run of backslashes.
_PY_EXTRACTOR = re.compile(
    r're\s*\.\s*(compile|search|match|fullmatch|findall|finditer|sub|split)'
    r'\s*\(\s*(r)?(["\'])((?:\\.|(?!\3)[^\\])+?)\3'
)
_JS_REGEXP = re.compile(r'new\s+RegExp\s*\(\s*(["\'])((?:\\.|(?!\1)[^\\])+?)\1')
# A `/` inside a character class (`[/]`) doesn't end the literal, but the
# plain "ordinary char" branch below has no notion of class boundaries and
# would stop there anyway. `_SLASH_LITERAL_CLASS` consumes a whole `[...]`
# run as one unit so a delimiter inside it can't be mistaken for the real
# terminator; it's excluded from both ordinary-char branches (same reasoning
# as excluding `\`) so `[` always has exactly one way to be consumed.
#
# `[` is also one of the valid lead-in characters below (`arr[0] = /re/`),
# so a run of unterminated classes (`[/[/[/...`) makes `.finditer()` retry
# this branch from every single one of them. Capping how far it searches
# for the closing `]` bounds each retry to constant work instead of
# rescanning the rest of the line, which is what kept the overall scan
# from degrading to quadratic on that input - no real character class is
# anywhere close to 200 characters long.
_SLASH_LITERAL_CLASS = r'\[(?:\\.|[^\]\n\\]){0,200}\]'
_JS_LITERAL = re.compile(
    r'(?:=|return|[(,\[!&|:])\s*\/'
    rf'((?:\\.|{_SLASH_LITERAL_CLASS}|[^/\n*\s\\\[])(?:\\.|{_SLASH_LITERAL_CLASS}|[^/\n\\\[])*?)'
    r'\/([gimsuy]{0,6})'
    r'(?=\s*[;),.\]|&?]|\s*$)'
)
_GO_EXTRACTOR = re.compile(
    r'regexp\s*\.\s*(?:MustCompile|Compile)\s*\(\s*'
    r'(?:`([^`]+)`|(["\'])((?:\\.|(?!\2)[^\\])+?)\2)'
)
_RS_EXTRACTOR = re.compile(r'Regex\s*::\s*new\s*\(\s*(r)?(["\'])((?:\\.|(?!\2)[^\\])+?)\2')
_RUBY_REGEXP_NEW = re.compile(r'Regexp\s*\.\s*new\s*\(\s*(["\'])((?:\\.|(?!\1)[^\\])+?)\1')
_RUBY_LITERAL = re.compile(
    r'(?:=~|!~|=|return|[(,\[!&|:])\s*\/'
    rf'((?:\\.|{_SLASH_LITERAL_CLASS}|[^/\n*\s\\\[])(?:\\.|{_SLASH_LITERAL_CLASS}|[^/\n\\\[])*?)'
    r'\/[imxo]{0,4}'
    r'(?=\s*[;),.\]|&?]|\s*$)'
)
_JAVA_EXTRACTOR = re.compile(r'Pattern\s*\.\s*compile\s*\(\s*(["\'])((?:\\.|(?!\1)[^\\])+?)\1')


def _unescape_backslashes(text: str, quote: str = '"') -> str:
    # These languages require doubling a backslash in a non-raw string
    # literal to produce a single literal backslash at runtime (e.g. Java's
    # "\\w+" is the only legal spelling of the regex \w+, since \w is not a
    # recognized Java string escape). Extraction grabs the source text
    # verbatim, so without this the detector sees a literal backslash
    # followed by "w" instead of the word-character class.
    #
    # A naive global "\\\\" -> "\\" replace mishandles a backslash-escaped
    # delimiter quote right after other backslashes (e.g. \\\" is really
    # one escaped backslash followed by an escaped quote, not an escaped
    # backslash followed by a bare backslash-quote), so walk the text and
    # resolve each escape pair in order instead.
    out = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char == "\\" and i + 1 < n and text[i + 1] in ("\\", quote):
            out.append(text[i + 1])
            i += 2
        else:
            out.append(char)
            i += 1
    return "".join(out)


_JAVA_QUOTE_RE = re.compile(r'\\Q(.*?)(?:\\E|$)')


def _resolve_java_quote_literal(pattern: str) -> str:
    # java.util.regex.Pattern's \Q...\E quotes everything between as
    # literal text, not regex syntax (and quotes to the end of the pattern
    # if there's no closing \E). Both confirmation engines model
    # JS/Python regex syntax, neither of which understands \Q/\E, so
    # without this a quoted "(a+)+" reads as real catastrophic-
    # backtracking syntax instead of nine literal characters.
    return _JAVA_QUOTE_RE.sub(lambda m: re.escape(m.group(1)), pattern)


@dataclass
class ExtractedPattern:
    file_path: str
    line: int
    pattern: str
    language: str
    flags: str = ""
    unanchored_search: bool = False
    full_match: bool = False


def extract_from_line(line: str, lang: str) -> list[tuple[str, str, bool, bool]]:
    patterns: list[tuple[str, str, bool, bool]] = []
    if lang == "python":
        for m in _PY_EXTRACTOR.finditer(line):
            method, raw_flag, quote, body = m.groups()
            p = body if raw_flag else _unescape_backslashes(body, quote)
            if p and len(p) >= 3:
                patterns.append(
                    (p, "", method in _PY_UNANCHORED_METHODS, method == "fullmatch")
                )
    elif lang == "js":
        for m in _JS_REGEXP.finditer(line):
            p = _unescape_backslashes(m.group(2), m.group(1))
            if p and len(p) >= 3:
                patterns.append((p, "", False, False))
        for m in _JS_LITERAL.finditer(line):
            p, flags = m.group(1), m.group(2)
            if p and len(p) >= 3:
                patterns.append((p, flags, False, False))
    elif lang == "go":
        for m in _GO_EXTRACTOR.finditer(line):
            raw_body, quote_char, quoted_body = m.group(1), m.group(2), m.group(3)
            p = raw_body if raw_body is not None else _unescape_backslashes(quoted_body, quote_char)
            if p and len(p) >= 3:
                patterns.append((p, "", False, False))
    elif lang == "rust":
        for m in _RS_EXTRACTOR.finditer(line):
            raw_flag, quote, body = m.groups()
            p = body if raw_flag else _unescape_backslashes(body, quote)
            if p and len(p) >= 3:
                patterns.append((p, "", False, False))
    elif lang == "ruby":
        for m in _RUBY_REGEXP_NEW.finditer(line):
            p = _unescape_backslashes(m.group(2), m.group(1))
            if p and len(p) >= 3:
                patterns.append((p, "", False, False))
        for m in _RUBY_LITERAL.finditer(line):
            p = m.group(1)
            if p and len(p) >= 3:
                patterns.append((p, "", False, False))
    elif lang == "java":
        for m in _JAVA_EXTRACTOR.finditer(line):
            p = _resolve_java_quote_literal(_unescape_backslashes(m.group(2), m.group(1)))
            if p and len(p) >= 3:
                patterns.append((p, "", False, False))
    return patterns


def extract_from_file(file_path: Path) -> list[ExtractedPattern]:
    lang = EXT_TO_LANG.get(file_path.suffix.lower())
    if lang is None:
        return []
    try:
        text = file_path.read_text(errors="replace")
    except OSError:
        return []

    extracted = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern, flags, unanchored_search, full_match in extract_from_line(line, lang):
            extracted.append(
                ExtractedPattern(
                    file_path=str(file_path),
                    line=lineno,
                    pattern=pattern,
                    language=lang,
                    flags=flags,
                    unanchored_search=unanchored_search,
                    full_match=full_match,
                )
            )
    return extracted
