import re

# A repeated group is just as vulnerable written with a brace quantifier
# ((a+){2,}) as with +/* ((a+)+) - both repeat a sub-pattern that can itself
# match the empty string or backtrack internally an unbounded number of
# times.
_REPEAT_RE = re.compile(r'[+*]|\{\d+,?\d*\}')
# `?` belongs here too: a group repeated many times whose body can itself
# match the empty string (an optional atom, (a?){100}) is just as ambiguous
# as one that can match multiple lengths via +/*/{m,n} - the engine still
# has to try every split of "how many of the 100 repetitions actually
# consumed a character" once the trailing requirement fails to line up.
_INNER_SUSPICIOUS_RE = re.compile(r'[+*?]|\{\d+,?\d*\}|\|')

# Structural shapes that commonly cause catastrophic backtracking and don't
# involve a parenthesized group at all. This is a cheap pre-filter only: a
# match here means "maybe vulnerable", never "confirmed" — confirmation
# comes from automata.py or timing.py.
_NON_GROUP_SUSPICIOUS_RE = re.compile(
    r'\[[^\]]+\][+*]\s*[+*]'        # [abc]++ style
    r'|\.[*+][^|)]{0,5}\.[*+]'      # .*.* style
)

# Two (or more) quantified atoms sitting directly next to each other -
# a+a+a+ style - is cubic/exponential whenever the atoms can match
# overlapping characters, since the engine has to try every way of
# splitting the input between them. Whether they actually overlap needs
# real analysis (that's what automata.py/timing.py are for); here it's
# enough to notice the adjacency so the pair reaches confirmation.
_ATOM = r'(?:\\.|\[[^\]]*\]|[^(){}|\[\]\\])'
_ADJACENT_REPEATS_RE = re.compile(
    rf'{_ATOM}(?:[+*]|\{{\d+,?\d*\}})' * 2
)


def _class_end(pattern: str, start: int, language: str) -> int:
    # Find the index of the `]` that closes the class opened at `start`
    # (the `[`), or `len(pattern)` if it never closes. Most engines (Python,
    # Java, Go, Rust, Ruby) treat a `]` immediately after `[` or `[^` as a
    # literal class member, not the closer (`[]a]` is a class of `]`/`a`) -
    # but JavaScript has no such exception, so `[^]` (a negated *empty*
    # class, matching any character including newline) closes right there.
    n = len(pattern)
    j = start + 1
    if j < n and pattern[j] == '^':
        j += 1
    if language != "js" and j < n and pattern[j] == ']':
        j += 1
    while j < n and pattern[j] != ']':
        j += 2 if pattern[j] == '\\' else 1
    return j


def _mask_character_classes(pattern: str, language: str = "") -> str:
    # `_NON_GROUP_SUSPICIOUS_RE` and `_ADJACENT_REPEATS_RE` both treat a
    # whole `[...]` as one atom via an unbounded `[^\]]*`/`[^\]]+` branch.
    # `.search()` retries that branch from every `[` it finds, and each
    # retry backtracks over the rest of the string before failing when the
    # class never closes - O(n) retries x O(n) backtrack each is quadratic
    # on a pattern full of unmatched `[`. Resolving every class in one
    # linear pass up front (same scan `_structural_parens` already does)
    # and replacing its contents with a fixed-size placeholder means those
    # regexes only ever see a `[...]` of constant width.
    out = []
    i = 0
    n = len(pattern)
    while i < n:
        char = pattern[i]
        if char == '\\' and i + 1 < n:
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if char == '[':
            j = _class_end(pattern, i, language)
            if j < n:
                out.append('[X]')
                i = j + 1
            else:
                # Unterminated class - everything from here to the end is
                # invalid regex syntax either way (confirmation will reject
                # it outright), so there's nothing worth preserving and
                # nothing left to scan.
                out.append('[')
                i = n
            continue
        out.append(char)
        i += 1
    return ''.join(out)


def _structural_parens(pattern: str, language: str):
    # Yield the index of every `(` and `)` that's actually a group
    # delimiter - skipping escaped characters (\() and character-class
    # contents ([a)]), where a parenthesis is just a literal character, not
    # structure.
    i = 0
    n = len(pattern)
    while i < n:
        char = pattern[i]
        if char == '\\':
            i += 2
            continue
        if char == '[':
            i = _class_end(pattern, i, language) + 1
            continue
        if char in '()':
            yield i, char
        i += 1


def _has_suspicious_group(pattern: str, language: str) -> bool:
    # A group that can itself backtrack ambiguously (via a nested quantifier
    # or alternation) and is then repeated is the classic catastrophic-
    # backtracking shape, however deeply that ambiguity is nested inside the
    # group - ((ab)+)+ is just as vulnerable as (a+)+. Scanning with a
    # balanced-paren stack (instead of a `[^)]*` regex fragment) means an
    # inner group's closing paren doesn't prematurely end the search.
    starts = []
    for i, char in _structural_parens(pattern, language):
        if char == '(':
            starts.append(i)
        elif char == ')':
            if not starts:
                continue
            start = starts.pop()
            if _REPEAT_RE.match(pattern, i + 1) and _INNER_SUSPICIOUS_RE.search(
                pattern[start + 1 : i]
            ):
                return True
    return False


def is_suspicious(pattern: str, unanchored: bool = False, language: str = "") -> bool:
    masked = _mask_character_classes(pattern, language)
    if (
        _has_suspicious_group(pattern, language)
        or bool(_NON_GROUP_SUSPICIOUS_RE.search(masked))
        or bool(_ADJACENT_REPEATS_RE.search(masked))
    ):
        return True
    # An unanchored search retries the whole pattern at every input
    # position, so even a single quantified atom with no internal ambiguity
    # (a+$) can be quadratic: each of the O(n) start positions scans forward
    # over the repeated atom before failing. That shape isn't suspicious
    # when matching is pinned to a fixed start (match/fullmatch), since
    # there's only ever one position to try.
    return unanchored and bool(_REPEAT_RE.search(pattern))
