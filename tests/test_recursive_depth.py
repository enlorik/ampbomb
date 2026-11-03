import time
from pathlib import Path

from ampbomb.checks.recursive_depth.check import RecursiveDepthCheck

_TESTDATA = Path(__file__).parent.parent / "testdata" / "recursive_depth"


def _run(file_path: Path):
    return RecursiveDepthCheck().run(file_path)


def test_unbounded_recursive_descent_is_flagged_high_confidence():
    findings = _run(_TESTDATA / "vulnerable" / "unbounded_descent.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"
    assert findings[0].rule_id == "recursive-depth.unbounded-recursion"


def test_same_function_with_threaded_max_depth_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "bounded_descent.py")
    assert findings == []


def test_mutual_recursion_with_no_guard_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "mutual_recursion.py")
    assert len(findings) == 2
    assert all(f.confidence == "high" for f in findings)


def test_mutual_recursion_with_threaded_depth_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "mutual_recursion_bounded.py")
    assert findings == []


def test_shrinking_input_bounded_recursion_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "shrinking_input_bounded.py")
    assert findings == []


def test_unconfirmed_bound_is_flagged_low_confidence():
    findings = _run(_TESTDATA / "vulnerable" / "unconfirmed_bound.py")
    assert len(findings) == 1
    assert findings[0].confidence == "low"


def test_js_unbounded_descent_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "unbounded_descent.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_js_bounded_descent_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "bounded_descent.js")
    assert findings == []


def test_js_this_method_recursion_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "this_method_recursion.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_ts_class_and_generic_recursion_is_flagged():
    # .ts files must be parsed with the real TypeScript grammar - a typed
    # class member and a generic function both broke the JS grammar with
    # parse errors and silently produced zero findings before it was added.
    findings = _run(_TESTDATA / "vulnerable" / "unbounded_descent.ts")
    assert len(findings) == 2
    assert all(f.confidence == "high" for f in findings)


def test_ts_bounded_method_recursion_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "bounded_descent.ts")
    assert findings == []


def test_file_with_no_recursion_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "no_recursion.py")
    assert findings == []


def test_method_based_self_recursion_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "method_recursion.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_same_named_methods_on_different_classes_do_not_collide():
    findings = _run(_TESTDATA / "vulnerable" / "same_named_methods.py")
    assert len(findings) == 1
    assert "A.handle" in findings[0].message
    assert "B.handle" not in findings[0].message


def test_comparison_must_actually_gate_the_call_to_count_as_a_guard():
    # `is_shallow = depth < 10` is a comparison that exists textually before
    # the call, but it's a dead local that gates nothing - the recursion is
    # unconditional. Must still be flagged, not waved through just because a
    # comparison involving `depth` appears somewhere earlier in the body.
    findings = _run(_TESTDATA / "vulnerable" / "non_gating_comparison.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_wrap_guard_moving_the_wrong_direction_is_flagged():
    # `if depth < max_depth: recurse(depth - 1, ...)` never terminates -
    # decreasing depth keeps satisfying "depth < max_depth" forever. A
    # comparison and an increment existing somewhere isn't enough; the
    # direction has to actually drive the condition to flip.
    findings = _run(_TESTDATA / "vulnerable" / "wrong_direction_wrap.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_countdown_style_wrap_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "countdown_bounded.py")
    assert findings == []


def test_growing_argument_is_not_mistaken_for_a_shrink():
    # `items + [1]` contains the param name as a substring but grows the
    # value - must not be treated like a real slice/subscript shrink.
    findings = _run(_TESTDATA / "vulnerable" / "growing_input_fake_shrink.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_recursive_call_in_else_branch_with_real_bound_is_not_flagged():
    # The guard condition is written as the early-exit shape in the *then*
    # branch, and the recursive call lives in the *else* - gated by the
    # condition being false, not true. Must not be confused with an
    # unconditional call that merely happens to sit inside the if-statement.
    findings = _run(_TESTDATA / "safe" / "else_branch_bounded.py")
    assert findings == []


def test_recursive_call_in_else_branch_without_real_bound_is_flagged():
    # Same shape as the safe case above, but depth moves the wrong way
    # (decrementing away from a fixed upper limit) so it never terminates.
    findings = _run(_TESTDATA / "vulnerable" / "else_branch_unbounded.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_recursive_call_in_elif_branch_with_real_bound_is_not_flagged():
    # `elif n < max_n: f(n + 1, max_n)` is gated by the elif's OWN
    # condition, not the original if's. tree-sitter attaches elif_clause
    # directly to the if_statement's "alternative" field rather than
    # nesting it as its own if_statement, so the elif's condition has to be
    # matched explicitly or this guard is invisible and the call reads as
    # unconditional.
    findings = _run(_TESTDATA / "safe" / "elif_bounded.py")
    assert findings == []


def test_recursive_call_in_elif_branch_wrong_direction_is_flagged():
    # Same shape as the safe case above, but n moves away from max_n
    # instead of toward it, so the elif's own condition never goes false.
    findings = _run(_TESTDATA / "vulnerable" / "elif_direction_wrong.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_recursive_call_in_else_after_elif_chain_is_not_flagged():
    # The call lives in the else of an if/elif/else chain - gated by the
    # negation of the nearest preceding condition (the elif's), not the
    # original if's.
    findings = _run(_TESTDATA / "safe" / "elif_chain_else_bounded.py")
    assert findings == []


def test_negated_comparison_guard_is_not_flagged():
    # `if not (depth < max_depth): return` is an ordinary bounded guard
    # written with a boolean negation around the comparison. The `not`
    # must flip the comparison's effective operator, or the direction
    # check reads it backwards and misses a real guard entirely.
    findings = _run(_TESTDATA / "safe" / "negated_comparison_bounded.py")
    assert findings == []


def test_negated_comparison_guard_wrong_direction_is_flagged():
    # Same shape as the safe case above, but depth moves away from
    # max_depth instead of toward it, so it's still genuinely unbounded.
    findings = _run(_TESTDATA / "vulnerable" / "negated_comparison_wrong_direction.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_js_negated_comparison_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "negated_comparison_bounded.js")
    assert findings == []


def test_exact_equality_base_case_is_not_flagged():
    # `if depth == max_depth: return` is a "count up to an exact bound"
    # guard - `==`/`!=` must be recognized as a guard operator, not
    # silently skipped the way they used to be.
    findings = _run(_TESTDATA / "safe" / "exact_equality_bounded.py")
    assert findings == []


def test_exact_equality_without_any_increment_is_flagged():
    # Same `==` guard, but depth is never actually moved, so the base
    # case can never be reached - genuinely unbounded.
    findings = _run(_TESTDATA / "vulnerable" / "exact_equality_no_increment.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_nested_helper_guard_does_not_mask_outer_unbounded_recursion():
    # `outer` recurses into itself completely unconditionally; it just
    # happens to lexically contain `helper`, a properly-guarded nested
    # function. Guard/increment detection must stay scoped to the function
    # actually being analyzed, or helper's unrelated counter gets mistaken
    # for a guard on outer's call.
    findings = _run(_TESTDATA / "vulnerable" / "nested_helper_scope_leak.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"
    assert "outer" in findings[0].message
    assert "helper" not in findings[0].message


def test_guard_nested_inside_unrelated_branch_is_still_flagged():
    # The `if n <= 0: return` only runs when `flag` is also true; when
    # `flag` is False the call after the outer if is reached completely
    # unconditionally. A guard nested one level inside a sibling branch
    # that doesn't contain the call must not be mistaken for one that does.
    findings = _run(_TESTDATA / "vulnerable" / "guard_inside_unrelated_branch.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_guard_nested_inside_unrelated_loop_is_still_flagged():
    # Same hole, different shape: the guard lives inside a for-loop body,
    # but the call sits after the loop, which may run zero iterations (or
    # never satisfy the guard condition) without ever reaching it.
    findings = _run(_TESTDATA / "vulnerable" / "guard_inside_unrelated_loop.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_guard_with_non_exhaustive_nested_consequence_is_still_flagged():
    # The outer `if n > max_n:` is a genuine sibling of the call, but its
    # own consequence only exits on a further, never-true condition
    # (`if False: return`) - the outer branch falls through regardless, so
    # the call after it is still reached unconditionally. A raw text
    # search for "return" inside the consequence would wrongly see this as
    # a guaranteed exit; it must actually confirm every path through the
    # consequence exits before trusting it as a guard.
    findings = _run(_TESTDATA / "vulnerable" / "guard_consequence_not_exhaustive.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_and_guard_in_early_exit_with_untouched_conjunct_is_flagged():
    # `if n > max_n and flag: return` only exits once BOTH operands are
    # true; `flag` defaults to False and is never set, so the AND can
    # never fire regardless of how `n` moves. Treating `n > max_n` as
    # sufficient on its own - ignoring that AND requires every operand - is
    # exactly the kind of guard this check exists to see through.
    findings = _run(_TESTDATA / "vulnerable" / "and_guard_with_untouched_conjunct.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_or_wrap_guard_with_always_true_disjunct_is_flagged():
    # `if n < max_n or always_true: recurse()` keeps recursing as long as
    # EITHER operand holds; `always_true` defaults to True and is never
    # changed, so the OR never goes false no matter how `n` moves. `n <
    # max_n` terminating on its own isn't enough when it's OR'd with
    # something that never does.
    findings = _run(_TESTDATA / "vulnerable" / "or_wrap_with_always_true_disjunct.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_and_early_exit_guard_is_not_flagged_when_both_bounds_confirmed():
    # Mirror of the AND vulnerable case above: here both conjuncts are
    # real, confirmed, direction-correct guards, so the AND is genuinely
    # guaranteed to eventually fire (both `n` and `m` climb past their
    # bounds). AND under an early-exit needs every operand to hold - and
    # here every operand actually does.
    findings = _run(_TESTDATA / "safe" / "and_early_exit_both_bounds_confirmed.py")
    assert findings == []


def test_or_wrap_guard_is_not_flagged_when_both_bounds_confirmed():
    # Mirror of the OR vulnerable case above: an OR that wraps the call
    # only stops once every disjunct goes false, and here both `n < max_n`
    # and `m < max_m` are real, confirmed, direction-correct guards that
    # both eventually go false.
    findings = _run(_TESTDATA / "safe" / "or_wrap_both_bounds_confirmed.py")
    assert findings == []


def test_base_case_check_inside_unrelated_branch_is_still_flagged():
    # The `if not items: return` base case only runs when `flag` is also
    # true; when `flag` is False the call after the outer if is reached
    # completely unconditionally, even though `items` does shrink on every
    # call. The same sibling-path requirement that applies to numeric
    # counter guards has to apply to the shrinking-input base case too.
    findings = _run(_TESTDATA / "vulnerable" / "base_case_inside_unrelated_branch.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_base_case_check_inside_unrelated_loop_is_still_flagged():
    # Same gap, different shape: the base-case check lives inside a
    # for-loop body that may run zero iterations (or never with `items`
    # empty), while the call sits after the loop and is reached regardless.
    findings = _run(_TESTDATA / "vulnerable" / "base_case_inside_unrelated_loop.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_nested_helper_same_name_as_module_function_does_not_collide():
    # A module-level `helper` and an unrelated `helper` nested inside
    # `outer` share a name but nothing else. Keying the function registry
    # by (class, name) alone would let the second one silently overwrite
    # the first's entry, dropping it from the call graph entirely - only
    # the nested, genuinely unguarded one should be flagged; the properly
    # guarded module-level one must still be analyzed and cleared.
    findings = _run(_TESTDATA / "vulnerable" / "nested_vs_module_name_collision.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"
    assert findings[0].line == 3


def test_nested_helpers_with_same_name_in_different_functions_do_not_collide():
    # Same collision shape, but both `helper`s are nested - one inside
    # `outer_a` (unguarded), one inside `outer_b` (guarded). Each must
    # resolve its own recursive call to itself, not to the other.
    findings = _run(_TESTDATA / "vulnerable" / "nested_vs_nested_name_collision.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"
    assert findings[0].line == 3


def test_js_strict_equality_guard_is_not_flagged():
    # `n === maxN` is the ordinary way to write an exact-equality bound in
    # JS/TS (it's what eqeqeq-style linting requires); the operator set
    # only knew about `==`/`!=` and treated `===` as unrecognized, which
    # made this read as having no guard at all.
    findings = _run(_TESTDATA / "safe" / "strict_equality_bounded.js")
    assert findings == []


def test_js_increment_operator_guard_is_not_flagged():
    # `n++` is the single most common way to advance a counter in JS/TS -
    # more common than `n += 1` or `n = n + 1` - but the increment scan
    # only recognized those two forms and never looked at
    # `update_expression` (the node type for `n++`/`++n`/`n--`/`--n`),
    # so this read as having no increment at all.
    findings = _run(_TESTDATA / "safe" / "increment_operator_bounded.js")
    assert findings == []


def test_js_else_branch_with_real_bound_is_not_flagged():
    # tree-sitter-javascript's else_clause has no "body" field at all
    # (unlike Python's), so resolving the else-branch's statement by field
    # name alone silently returns None in JS/TS - the call-in-else-branch
    # guard shape this check specifically set out to handle (see
    # f8f0444) was invisible in the two languages it was never tested in.
    findings = _run(_TESTDATA / "safe" / "else_branch_bounded.js")
    assert findings == []


def test_js_else_branch_without_real_bound_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "else_branch_unbounded.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_ts_else_branch_with_real_bound_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "else_branch_bounded.ts")
    assert findings == []


def test_dense_mutual_call_graph_does_not_blow_up(tmp_path):
    # Every function calls every other function once - an ordinary shape for
    # a dispatch table or visitor, and the thing that used to make cycle
    # detection exponential before it was rewritten around Tarjan's SCC.
    n = 30
    functions = []
    for i in range(n):
        calls = "\n    ".join(f"f{j}(x)" for j in range(n) if j != i)
        functions.append(f"def f{i}(x):\n    {calls}\n    return x")
    source_path = tmp_path / "dense.py"
    source_path.write_text("\n\n".join(functions))

    start = time.monotonic()
    findings = RecursiveDepthCheck().run(source_path)
    elapsed = time.monotonic() - start

    assert elapsed < 5.0
    assert len(findings) == n * (n - 1)


def test_deeply_nested_literal_does_not_crash_the_scanner(tmp_path):
    # A file with no functions at all, just deeply nested syntax - the
    # recursive tree-walk used to blow Python's own call-stack recursion
    # limit on shapes like this and crash the whole scan instead of just
    # reporting zero findings.
    depth = 1200
    source_path = tmp_path / "deeply_nested.js"
    source_path.write_text("[" * depth + "]" * depth + ";\n")

    findings = RecursiveDepthCheck().run(source_path)

    assert findings == []


def test_outer_calling_a_nested_helper_is_resolved_for_mutual_recursion():
    # `outer` calls its own nested `inner`, which calls back into `outer` -
    # genuine mutual recursion. Resolving a bare call from the scope
    # enclosing the caller (skipping the caller's own locals) missed the
    # outer-to-inner edge entirely, since `inner` is registered as a local
    # of `outer`, not of whatever encloses `outer`.
    findings = _run(_TESTDATA / "vulnerable" / "nested_mutual_recursion.py")
    assert len(findings) == 2
    assert all(f.confidence == "high" for f in findings)


def test_full_copy_slice_is_not_mistaken_for_a_shrink():
    # `items[:]` is a full copy, not a narrower view - unlike `items[1:]` or
    # `items[:-1]`, it never gets any smaller call over call, so it must not
    # be accepted as a base-case guard.
    findings = _run(_TESTDATA / "vulnerable" / "full_copy_fake_shrink.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_counter_increment_only_on_a_conditional_path_is_flagged():
    # `n` is only incremented inside `if flag:`, but the call after it runs
    # regardless of `flag`. With `flag=False`, `n` never moves and the
    # `n >= 10` guard never fires - textual position before the call isn't
    # enough, the increment has to be on the call's own guaranteed path.
    findings = _run(_TESTDATA / "vulnerable" / "counter_increment_off_path.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_argument_at_wrong_position_is_not_mistaken_for_the_guarded_params_own_step():
    # `f(depth, depth + 1)` binds `depth + 1` to the second parameter
    # (`value`), not to `depth` - the first argument passes `depth`
    # through unchanged. The guarded variable's name appearing somewhere in
    # the call's arguments isn't enough; it has to be the argument at
    # `depth`'s own position.
    findings = _run(_TESTDATA / "vulnerable" / "misattributed_argument_position.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_zero_step_increment_is_not_mistaken_for_progress():
    # `f(n + 0)` has the `+` operator the guard expects, but adding zero
    # never actually moves `n` toward the `n >= 10` bound.
    findings = _run(_TESTDATA / "vulnerable" / "zero_step_increment.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_emptiness_check_anded_with_another_conjunct_is_still_flagged():
    # `len(items) == 0 and flag` only early-exits when both hold - with
    # `flag=False`, the function keeps recursing on an already-empty
    # `items`. A bare substring match for the emptiness check inside that
    # `and` would wrongly treat it the same as an unconditional base case.
    findings = _run(_TESTDATA / "vulnerable" / "and_conjunct_emptiness_guard.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_module_function_recursion_is_not_masked_by_a_same_named_method():
    # A module-level `walk` and `C.walk` share the exact same
    # `enclosing_function` of `None` - the method must not overwrite the
    # bare function's own entry in that shared lookup bucket, or the
    # module-level recursion's call graph loses its cycle entirely.
    findings = _run(_TESTDATA / "vulnerable" / "same_named_method_masks_module_function.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_non_exhaustive_elif_chain_before_an_unconditional_call_is_flagged():
    # `if flag: return` / `elif other_flag: return` with no final `else`
    # can still fall through when both are false - not a guaranteed exit,
    # so it must not count as a guard for the unconditional call after it.
    findings = _run(_TESTDATA / "vulnerable" / "non_exhaustive_elif_chain_guard.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_equality_bound_with_a_step_that_overshoots_it_is_flagged():
    # `n += 2` toward `n == 3` starting from 0 jumps 0, 2, 4, 6, ... and
    # never lands on 3 exactly - unlike an inequality threshold, an exact
    # equality bound needs every step to be exactly 1 to be confirmed.
    findings = _run(_TESTDATA / "vulnerable" / "equality_bound_unreachable_step.py")
    assert len(findings) == 1
    assert findings[0].confidence == "low"


def test_bound_parameter_moving_with_the_counter_is_flagged():
    # `def f(n=0, limit=10)` with `if n >= limit: return` then
    # `f(n + 1, limit + 1)` - `limit` has a numeric default, but the
    # recursive call increments it right along with `n`, so the gap
    # between them never closes. A numeric default alone doesn't prove the
    # bound stays fixed call over call.
    findings = _run(_TESTDATA / "vulnerable" / "moving_bound_parameter.py")
    assert len(findings) == 1


def test_local_increment_reset_by_the_next_call_is_flagged():
    # `if n >= 10: return` / `n += 1` / `return f(0)` - `n` is incremented
    # locally, but the next call always restarts from a literal `0`, so
    # the increment never accumulates and the recursion is unbounded.
    findings = _run(_TESTDATA / "vulnerable" / "local_increment_reset_by_call.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_chained_comparison_guard_is_flagged():
    # `if n >= 10 >= 20: return` is a chained comparison - tree-sitter
    # represents it as one comparison_operator with two operators, not two
    # nested binary nodes. Pairing only the first and last operand would
    # misread this as `n >= 20` and wrongly confirm termination even
    # though `10 >= 20` is false and the guard never fires.
    findings = _run(_TESTDATA / "vulnerable" / "chained_comparison_guard.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_annotated_parameters_are_still_recognized_as_bounded():
    # `def f(n: int, limit: int = 10)` - tree-sitter-python represents
    # annotated parameters as `typed_parameter`/`typed_default_parameter`,
    # not the plain `identifier`/`default_parameter` shapes the parameter
    # extraction originally looked for. Missing them entirely emptied the
    # parameter list, which made a perfectly bounded function read as
    # having no confirmable bound at all.
    findings = _run(_TESTDATA / "safe" / "annotated_parameters_bounded.py")
    assert findings == []


def test_js_arrow_function_recursion_is_flagged():
    # `const walk = (node) => walk(node.child)` - an arrow function has no
    # "name" field of its own, so it never entered the call graph at all
    # and its unguarded recursion produced no finding.
    findings = _run(_TESTDATA / "vulnerable" / "arrow_function_unbounded.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_js_function_expression_recursion_is_flagged():
    # `const walk = function (node) { return walk(node.child); }` - same
    # gap as the arrow-function case, for the other common nameless
    # function-literal shape.
    findings = _run(_TESTDATA / "vulnerable" / "function_expression_unbounded.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_js_arrow_function_with_depth_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "arrow_function_bounded.js")
    assert findings == []


def test_shrink_argument_at_the_wrong_position_is_flagged():
    # `if not items: return` / `return f(items, items[1:])` - the second
    # argument shrinks, but `items` itself binds to the *first* argument,
    # which passes the unshrunk value straight through. A shrinking
    # argument only counts as the guarded param's own base case when it
    # actually sits at that param's own position.
    findings = _run(_TESTDATA / "vulnerable" / "shrink_argument_wrong_position.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_mutual_recursion_with_mismatched_param_order_is_flagged():
    # `a(n=0, other=0)` calls `b(n + 1, 0)` while `b(other=0, n=0)` calls
    # `a(0, n + 1)` - each function's own guard and "n + 1" argument look
    # locally advanced, but position 0 binds to `b`'s `other` and `a`'s
    # `n` respectively, so each call actually resets the *other*
    # function's own `n` to 0 every time. Checking the argument at
    # `n`'s own position in the caller isn't enough across mutually
    # recursive functions with different parameter orders - it has to
    # bind to the same name on the resolved callee's side too.
    findings = _run(_TESTDATA / "vulnerable" / "mutual_recursion_mismatched_param_order.py")
    assert len(findings) == 2
    assert all(f.confidence == "high" for f in findings)


def test_shadowed_module_constant_is_flagged_low_confidence():
    # Module-level `LIMIT = 10`, but the function does `LIMIT = n + 10`
    # before `if n >= LIMIT: return` - its own local `LIMIT` shadows the
    # module constant and recomputes every call, so the "bound" always
    # sits 10 past `n` and the guard never fires. Name membership in the
    # module-constants set alone isn't enough; a local rebinding of the
    # same name has to be excluded.
    findings = _run(_TESTDATA / "vulnerable" / "shadowed_module_constant.py")
    assert len(findings) == 1
    assert findings[0].confidence == "low"


def test_increment_overwritten_by_a_later_reset_is_flagged():
    # `if n >= 10: return` / `n += 1` / `n = 0` / `return f(n)` has a real
    # increment, but a later plain reset undoes it before the call ever
    # sees it - only the LAST guaranteed-path write to `n` before the call
    # should count, not just the first qualifying one found anywhere
    # earlier in the function.
    findings = _run(_TESTDATA / "vulnerable" / "increment_overwritten_before_call.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_mutual_recursion_with_oscillating_direction_is_flagged():
    # `a(n=5)` guards `n >= 10` and calls `b(n + 1)`, while `b(n=5)`
    # guards `n <= 0` and calls `a(n - 1)` - each edge looks confirmed in
    # isolation (each advances `n` the right way for *its own* guard), but
    # the two directions cancel out: `a(5) -> b(6) -> a(5) -> ...`
    # oscillates forever without ever reaching either bound. Confirming
    # every edge of a cycle independently misses that the cycle as a
    # whole never makes real progress.
    findings = _run(_TESTDATA / "vulnerable" / "mutual_recursion_oscillating_direction.py")
    assert len(findings) == 2
    assert all(f.confidence == "high" for f in findings)


def test_null_check_guarding_a_slice_shrink_is_flagged():
    # `if items == None: return` then `return f(items[1:])` - slicing a
    # list can only ever produce `[]`, never `None`, so this guard never
    # fires no matter how many times the recursion runs. A None/null
    # check must not be treated as equivalent to the emptiness check a
    # slice-shrink base case actually needs.
    findings = _run(_TESTDATA / "vulnerable" / "null_check_guarding_a_slice_shrink.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_keyword_argument_advancing_the_counter_is_not_flagged():
    # `return f(n=n + 1)` passes the same step as the positional
    # `f(n + 1)`, just spelled as a keyword argument - which binds to `n`
    # by name, not by position in the call's argument list, and must be
    # recognized as the same real progress.
    findings = _run(_TESTDATA / "safe" / "keyword_argument_bounded.py")
    assert findings == []


def test_deeply_nested_early_exit_branch_does_not_crash_the_scanner(tmp_path):
    # The *consequence* of a guard - not the condition this time - built
    # from ~1,200 nested, exhaustive `if`/`else` blocks. `_is_early_exit`
    # walks that structure to confirm every path through it actually
    # exits; doing that recursively nests deep enough to exceed Python's
    # own call-stack recursion limit, the same crash `_evaluate_condition`
    # already had to be made iterative to avoid.
    depth = 1200
    lines = []
    for level in range(depth):
        indent = "        " + "    " * level
        lines.append(f"{indent}if flag:")
        lines.append(f"{indent}    return")
        lines.append(f"{indent}else:")
    lines.append("        " + "    " * depth + "return")
    source = (
        "def f(n=0, flag=False):\n    if n >= 10:\n"
        + "\n".join(lines)
        + "\n    return f(n + 1)\n"
    )
    source_path = tmp_path / "deeply_nested_early_exit.py"
    source_path.write_text(source)

    findings = RecursiveDepthCheck().run(source_path)

    assert findings == []


def test_unparenthesized_arrow_function_parameter_is_not_flagged():
    # `const f = n => { if (n >= 10) return; return f(n + 1); };` -
    # tree-sitter exposes the unparenthesized single parameter through a
    # singular "parameter" field rather than "parameters", so looking up
    # "parameters" alone finds nothing and the argument-progress check
    # rejects `n + 1` as if `f` had no parameters at all.
    findings = _run(_TESTDATA / "safe" / "unparenthesized_arrow_param_bounded.js")
    assert findings == []


def test_same_named_local_classes_in_different_factories_do_not_collide():
    # `factory_one` and `factory_two` each define their own local class
    # named `C` with a method named `walk` - two distinct class nodes that
    # merely share a name. Keying the method lookup by name string alone
    # would let the second `C.walk` silently overwrite the first's entry,
    # so `factory_one`'s genuinely unguarded `self.walk()` resolves to
    # `factory_two`'s nonrecursive `walk` instead of its own and produces
    # no finding at all.
    findings = _run(_TESTDATA / "vulnerable" / "same_named_local_classes_do_not_collide.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"
    assert "C.walk" in findings[0].message
    assert findings[0].line == 4


def test_js_truthy_check_guarding_a_slice_shrink_is_flagged():
    # `if (!items) return;` then `return f(items.slice(1));` - a
    # JavaScript array is truthy even when empty, so `!items` only ever
    # catches `null`/`undefined`, never guards the `[]` a `.slice()`
    # shrink actually produces. Unlike Python's `not items` (which really
    # is a correct emptiness check for a list), JS/TS truthiness negation
    # must not be treated as equivalent to collection emptiness.
    findings = _run(_TESTDATA / "vulnerable" / "js_truthy_check_guarding_a_slice_shrink.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_js_array_identity_equality_guard_is_flagged():
    # `if (items == []) return;` then `return f(items.slice(1));` - in
    # JavaScript, `==`/`===` on arrays compares identity, not contents, so
    # `items == []` is never true no matter how empty `items` actually is
    # - it only ever reads as true for Python, where `==` really does
    # compare list contents.
    findings = _run(_TESTDATA / "vulnerable" / "js_array_identity_equality_guard.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_python_list_literal_equality_is_still_a_valid_base_case():
    # `if items == []: return` is a genuine emptiness check in Python
    # specifically, since `==` there compares list contents - the
    # JS/TS-specific exclusion above must not also exclude the one
    # language where this pattern is actually correct.
    findings = _run(_TESTDATA / "safe" / "python_list_literal_equality_bounded.py")
    assert findings == []


def test_named_function_expression_outer_binding_call_is_flagged():
    # `const outer = function inner() { return outer(); };` - the
    # function's own internal name is `inner` (only usable for
    # self-reference from within its own body), but the call inside the
    # body uses `outer`, the variable it's actually assigned to. Only
    # registering the expression's own internal name leaves `outer`
    # unresolved and the unbounded recursion unflagged.
    findings = _run(_TESTDATA / "vulnerable" / "named_function_expression_outer_binding_call.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_named_function_expression_internal_name_self_call_is_flagged():
    # An unrelated module-level `function inner() {}` already owns the
    # bare name `inner` at module scope. `const outer = function inner()
    # { return inner(); };` self-calls using that same internal name, but
    # the reference has to resolve to the expression's own body - not to
    # the unrelated module-level declaration that happens to share its
    # name - or the real unbounded recursion here goes undetected.
    findings = _run(_TESTDATA / "vulnerable" / "named_function_expression_internal_name_self_call.js")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_module_constant_reassigned_non_numeric_is_flagged():
    # `LIMIT = 10` followed immediately by `LIMIT = float("inf")` at
    # module scope - the name was numeric once, but its last binding
    # isn't, so treating it as a confirmed constant bound lets `n >=
    # LIMIT` look guarded when it can never actually fire.
    findings = _run(_TESTDATA / "vulnerable" / "module_constant_reassigned_non_numeric.py")
    assert len(findings) == 1
    assert findings[0].confidence == "low"


def test_parameter_shadowing_a_function_name_is_not_a_self_call():
    # `def f(f): return f()` - the bare name `f` inside the body refers to
    # the parameter, which shadows the module-level function of the same
    # name. The call resolves to whatever `f` is actually called with
    # (`f(lambda: 1)` here), never back into this function itself, so
    # this isn't recursive at all and must not be flagged.
    findings = _run(_TESTDATA / "safe" / "shadowed_parameter_not_recursive.py")
    assert findings == []


def test_deeply_nested_or_condition_does_not_crash_the_scanner(tmp_path):
    # A guard condition built from ~1,100 chained `or`s nests the boolean
    # AST past Python's own recursion limit. `_walk`/`_walk_own_scope` were
    # already made iterative for exactly this shape of input; evaluating
    # the guard's own condition tree has to be too, or one source file
    # like this aborts the scan for every other file in the batch.
    depth = 1100
    condition = " or ".join(f"flag{i}" for i in range(depth))
    source = f"def f(n=0):\n    if {condition}:\n        return\n    return f(n + 1)\n"
    source_path = tmp_path / "deeply_nested_condition.py"
    source_path.write_text(source)

    findings = RecursiveDepthCheck().run(source_path)

    assert len(findings) == 1
    assert findings[0].confidence == "high"
