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


def test_dot_star_group_is_suspicious():
    assert is_suspicious("(.*)+$")


def test_plain_repeated_group_without_inner_ambiguity_is_not_suspicious():
    assert not is_suspicious("(abc)+$")


def test_unparenthesized_literal_is_not_suspicious():
    assert not is_suspicious("a{1,50}")
