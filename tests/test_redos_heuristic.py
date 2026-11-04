import time

from ampbomb.checks.redos.heuristic import is_suspicious


def test_simple_repeated_group_is_suspicious():
    assert is_suspicious("(a+)+$")


def test_nested_group_with_inner_quantifier_is_suspicious():
    # The inner ambiguity (ab)+ is wrapped in an outer group that's itself
    # repeated - a `[^)]*` scan stops at the inner `)` and never notices the
    # outer group is suspicious at all.
    assert is_suspicious("^((ab)+)+$")


def test_alternation_group_is_suspicious():
    assert is_suspicious("(a|b)+$")


def test_group_with_optional_inner_atom_is_suspicious():
    # A group repeated many times whose body can itself match the empty
    # string ((a?){100}) is just as ambiguous as one with a +/*/{m,n} inner
    # quantifier - there are many ways to split "how many of the 100
    # repetitions consumed a character" once a trailing requirement fails
    # to line up at the end.
    assert is_suspicious("(a?){100}$")


def test_dot_star_group_is_suspicious():
    assert is_suspicious("(.*)+$")


def test_plain_repeated_group_without_inner_ambiguity_is_not_suspicious():
    assert not is_suspicious("(abc)+$")


def test_unparenthesized_literal_is_not_suspicious():
    assert not is_suspicious("a{1,50}")


def test_adjacent_quantified_atoms_without_a_group_are_suspicious():
    # a+a+a+ has no group at all, but three quantified atoms back to back
    # that can all match the same characters is the cubic-backtracking
    # shape just as much as a repeated group is.
    assert is_suspicious("^a+a+a+$")


def test_single_quantified_atom_is_not_suspicious():
    assert not is_suspicious("a+")


def test_single_quantified_atom_is_suspicious_when_unanchored():
    # A pinned match (match/fullmatch) only ever tries one start position,
    # so a lone quantifier can't be quadratic. An unanchored search retries
    # at every position, which is itself enough to make even this simple
    # shape worth confirming.
    assert is_suspicious("a+$", unanchored=True)
    assert not is_suspicious("a+$")


def test_closing_bracket_inside_character_class_does_not_break_group_tracking():
    # The `)` inside `[a)]` is a literal character, not a group delimiter -
    # treating it as one pops the real group too early and the actual
    # closing paren (and its +) never gets matched up with the opening one.
    assert is_suspicious("^([a)]+)+$")


def test_escaped_paren_does_not_break_group_tracking():
    # The escaped `)` here is a literal character inside the group, not its
    # closing delimiter - treating it as structural closes the group one
    # character early, so the quantifier right after the real `)` (the one
    # that actually repeats the group) never gets matched up with it.
    assert is_suspicious(r"^(a\)+)+$")


def test_character_class_followed_by_double_quantifier_is_still_detected():
    # Masking a class's contents to a fixed placeholder before running the
    # non-group shape check must preserve "this whole class is followed by
    # a double quantifier" detection - only the class's internal content
    # (irrelevant to that shape) is replaced.
    assert is_suspicious("[abc]++")


def test_unterminated_character_class_run_does_not_scan_quadratically():
    # `\[[^\]]+\]` backtracks over the rest of the string from every `[`
    # when none of them ever find a closing `]` - O(n) starting positions x
    # O(n) backtrack each. Masking classes in one linear pass up front
    # means these regexes never see more than a constant-width `[...]`.
    pattern = "[" * 80_000
    start = time.monotonic()
    result = is_suspicious(pattern)
    assert time.monotonic() - start < 1.0
    assert result is False


def test_js_empty_negated_class_is_recognized_as_closed():
    # [^] is a valid (if unusual) JavaScript class matching any character,
    # including newline - closed right at the first `]`. Treating that `]`
    # as a literal class member instead (the convention most other engines
    # use) swallows the rest of the pattern looking for a second `]` that
    # was never there, hiding everything structural beyond it.
    assert is_suspicious("([^]+)+b$", language="js")


def test_python_leading_bracket_in_class_is_still_treated_as_literal():
    # Unlike JS, Python (and most other engines) treat a `]` immediately
    # after `[`/`[^` as a literal class member, not the closer - [^]a]
    # is "not ']' or 'a'", a class five characters wide. Closing early at
    # the first `]` (the JS rule) leaves a stray "a]" right after the
    # masked class, which breaks up the adjacency this shape depends on.
    assert is_suspicious("[^]a]++")
    assert not is_suspicious("[^]a]++", language="js")
