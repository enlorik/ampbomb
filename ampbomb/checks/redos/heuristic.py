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


def _structural_parens(pattern: str):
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
            j = i + 1
            if j < n and pattern[j] == '^':
                j += 1
            if j < n and pattern[j] == ']':
                j += 1
            while j < n and pattern[j] != ']':
                j += 2 if pattern[j] == '\\' else 1
            i = j + 1
            continue
        if char in '()':
            yield i, char
        i += 1


def _has_suspicious_group(pattern: str) -> bool:
    # A group that can itself backtrack ambiguously (via a nested quantifier
    # or alternation) and is then repeated is the classic catastrophic-
    # backtracking shape, however deeply that ambiguity is nested inside the
    # group - ((ab)+)+ is just as vulnerable as (a+)+. Scanning with a
    # balanced-paren stack (instead of a `[^)]*` regex fragment) means an
    # inner group's closing paren doesn't prematurely end the search.
    starts = []
    for i, char in _structural_parens(pattern):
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


def is_suspicious(pattern: str, unanchored: bool = False) -> bool:
    if (
        _has_suspicious_group(pattern)
        or bool(_NON_GROUP_SUSPICIOUS_RE.search(pattern))
        or bool(_ADJACENT_REPEATS_RE.search(pattern))
    ):
        return True
    # An unanchored search retries the whole pattern at every input
    # position, so even a single quantified atom with no internal ambiguity
    # (a+$) can be quadratic: each of the O(n) start positions scans forward
    # over the repeated atom before failing. That shape isn't suspicious
    # when matching is pinned to a fixed start (match/fullmatch), since
    # there's only ever one position to try.
    return unanchored and bool(_REPEAT_RE.search(pattern))
