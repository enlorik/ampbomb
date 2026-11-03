import importlib.util
from pathlib import Path

import pytest
import yaml

from ampbomb.checks.yaml_bomb.check import YamlBombCheck

_TESTDATA = Path(__file__).parent.parent / "testdata" / "yaml_bomb"


def _run(file_path: Path):
    return YamlBombCheck().run(file_path)


def _load_fixture_module(name: str):
    path = _TESTDATA / "safe" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _aliased_yaml(alias_count: int) -> str:
    lines = ["root: &a value", "items:"]
    lines += ["  - *a"] * alias_count
    return "\n".join(lines) + "\n"


def _sequence_only_aliased_yaml(alias_count: int) -> str:
    lines = ["- &a value"]
    lines += ["- *a"] * alias_count
    return "\n".join(lines) + "\n"


def test_plain_safe_load_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "plain_safe_load.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "yaml-bomb.unbounded-anchor-alias-expansion"


def test_plain_load_all_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "plain_load_all.py")
    assert len(findings) == 1


def test_from_import_load_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "from_import_load.py")
    assert len(findings) == 1


def test_js_yaml_load_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_load.js")
    assert len(findings) == 1


def test_mixed_guarded_and_unguarded_call_flags_only_the_unguarded_one():
    findings = _run(_TESTDATA / "vulnerable" / "mixed_guarded_and_unguarded.py")
    assert len(findings) == 1
    assert findings[0].line == 24


def test_full_load_and_unsafe_load_are_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "full_and_unsafe_load.py")
    assert len(findings) == 2


def test_fake_comment_guard_does_not_suppress_the_call():
    findings = _run(_TESTDATA / "vulnerable" / "fake_comment_guard.py")
    assert len(findings) == 1


def test_unrelated_load_function_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "unrelated_load_function.py")
    assert findings == []


def test_billion_laughs_fixture_expands_via_shared_aliases_not_copies():
    data = yaml.safe_load((_TESTDATA / "vulnerable" / "billion_laughs.yaml").read_text())
    # SafeLoader parses this instantly because every alias is the *same*
    # Python object, not a copy - that's exactly why it doesn't block the
    # bomb: anything that walks the structure without alias-aware dedup
    # (toJSON, deep copy, naive recursion) revisits that one object 9**8
    # times and explodes, even though yaml.safe_load() itself stays cheap.
    assert data["b"][0] is data["a"]
    assert data["i"][0] is data["h"]
    assert len(data["a"]) == 9


def test_custom_loader_with_alias_count_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "guarded_loader.py")
    assert findings == []


def test_custom_loader_guarding_load_all_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "guarded_load_all.py")
    assert findings == []


def test_guarded_loader_fixture_actually_enforces_its_alias_limit():
    # The scanner recognizing this pattern is only half the story - the
    # fixture itself has to really reject a document over MAX_ALIASES=100,
    # not just read an attribute PyYAML never populates.
    module = _load_fixture_module("guarded_loader")
    module.load_config(_aliased_yaml(50))
    with pytest.raises(ValueError):
        module.load_config(_aliased_yaml(150))


def test_guarded_load_all_fixture_actually_enforces_its_alias_limit():
    module = _load_fixture_module("guarded_load_all")
    module.load_documents(_aliased_yaml(20))
    with pytest.raises(ValueError):
        module.load_documents(_aliased_yaml(80))


def test_guarded_loader_fixture_enforces_limit_on_sequence_only_documents():
    # construct_yaml_map never runs for a document with no mapping nodes at
    # all - the limit has to be enforced in compose_node itself to catch
    # this, not merely tagged there for a mapping-node check to read later.
    module = _load_fixture_module("guarded_loader")
    module.load_config(_sequence_only_aliased_yaml(50))
    with pytest.raises(ValueError):
        module.load_config(_sequence_only_aliased_yaml(150))


def test_guarded_load_all_fixture_enforces_limit_on_sequence_only_documents():
    module = _load_fixture_module("guarded_load_all")
    module.load_documents(_sequence_only_aliased_yaml(20))
    with pytest.raises(ValueError):
        module.load_documents(_sequence_only_aliased_yaml(80))


def test_file_with_no_yaml_calls_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "no_yaml_calls.ts")
    assert findings == []


def test_loader_override_without_add_constructor_is_flagged():
    # PyYAML dispatches constructors via a class-level dict, not normal method
    # resolution, so overriding construct_yaml_map without re-registering it
    # via add_constructor never actually runs - the call must still be flagged.
    findings = _run(_TESTDATA / "vulnerable" / "unregistered_loader_override.py")
    assert len(findings) == 1


def test_aliased_module_import_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "aliased_module_import.py")
    assert len(findings) == 1


def test_custom_loader_with_compose_node_alias_guard_is_not_flagged():
    # Composer.compose_node is dispatched via normal method resolution
    # (unlike construct_yaml_map's class-level constructor dict), so counting
    # AliasEvent occurrences there and raising above a limit is a real guard
    # with no re-registration step required.
    findings = _run(_TESTDATA / "safe" / "guarded_compose_node.py")
    assert findings == []


def test_js_yaml_aliased_require_binding_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_aliased_require.js")
    assert len(findings) == 1


def test_js_yaml_named_import_binding_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_named_import.ts")
    assert len(findings) == 1


def test_js_unrelated_module_named_yaml_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "js_unrelated_yaml_named_variable.js")
    assert findings == []


def test_c_accelerated_loader_bypasses_compose_node_override_and_is_flagged():
    # CSafeLoader/CLoader parse and compose via libyaml in C, so a Python
    # compose_node override on a subclass is never actually called - it must
    # still be flagged as unguarded.
    findings = _run(_TESTDATA / "vulnerable" / "c_accelerated_compose_node_bypass.py")
    assert len(findings) == 1


def test_js_yaml_call_only_in_a_comment_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "js_yaml_call_only_in_comment.js")
    assert findings == []


def test_compose_node_with_unrelated_comparison_is_flagged():
    # An alias-event reference elsewhere in the method and an unrelated
    # `if index == 0` comparison must not be mistaken for a real guard - the
    # bound comparison has to actually gate the raise.
    findings = _run(_TESTDATA / "vulnerable" / "compose_node_unrelated_comparison.py")
    assert len(findings) == 1


def test_positional_loader_arg_unguarded_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "positional_loader_arg.py")
    assert len(findings) == 1


def test_positional_loader_arg_guarded_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "positional_guarded_loader.py")
    assert findings == []


def test_js_yaml_call_inside_template_interpolation_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_call_in_template_expr.js")
    assert len(findings) == 1


def test_js_yaml_mention_in_template_literal_text_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "js_yaml_mention_in_template_text.js")
    assert findings == []


def test_js_yaml_require_destructure_colon_rename_is_flagged():
    # CommonJS destructuring renames with `:` (`{ load: parseYaml }`), not
    # the ES-module `as` keyword.
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_require_destructure_renamed.js")
    assert len(findings) == 1


def test_js_yaml_require_destructure_plain_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_require_destructure_plain.js")
    assert len(findings) == 1


def test_js_yaml_load_all_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_load_all.js")
    assert len(findings) == 1


def test_subclass_of_guarded_loader_with_no_override_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "guarded_loader_subclass.py")
    assert findings == []


def test_js_regex_literal_does_not_hide_a_later_call():
    # `/'/g` must not be mistaken for the start of a string by the lexer,
    # which would blank out everything after it including the real call.
    findings = _run(_TESTDATA / "vulnerable" / "js_regex_literal_before_call.js")
    assert len(findings) == 1


def test_js_yaml_call_split_across_lines_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_call_split_across_lines.js")
    assert len(findings) == 1


def test_js_namespace_suffix_collision_is_not_flagged():
    # "notyaml" ends with "yaml" - matching must require a left word
    # boundary so the resolved "yaml" alias can't match inside it.
    findings = _run(_TESTDATA / "safe" / "js_namespace_suffix_collision.js")
    assert findings == []


def test_js_yaml_call_text_inside_regex_literal_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "js_yaml_call_text_inside_regex.js")
    assert findings == []


def test_parameter_shadowing_import_is_not_flagged():
    # A function parameter named `safe_load` shadows the module-level yaml
    # import within that function's own scope - it's never the real yaml
    # function here.
    findings = _run(_TESTDATA / "safe" / "parameter_shadows_import.py")
    assert findings == []


def test_local_import_does_not_leak_into_an_unrelated_sibling_function():
    # The local `from yaml import safe_load as parse` inside the first
    # function is a real unguarded call and must be flagged - but it must
    # not also leak into the second, unrelated function's own "parse"
    # parameter.
    findings = _run(_TESTDATA / "vulnerable" / "local_import_does_not_leak_to_other_function.py")
    assert len(findings) == 1


def test_qualified_loader_reference_is_not_confused_with_same_named_local_class():
    # yaml.SafeLoader is always the real built-in, even when a local class
    # happens to share that same final attribute name - only a bare name
    # reference can mean the local guarded class.
    findings = _run(_TESTDATA / "vulnerable" / "qualified_loader_name_collision.py")
    assert len(findings) == 1


def test_default_value_call_is_resolved_in_the_enclosing_scope():
    findings = _run(_TESTDATA / "vulnerable" / "default_value_evaluated_in_enclosing_scope.py")
    assert len(findings) == 1


def test_js_bare_name_property_access_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "js_bare_name_property_access_collision.js")
    assert findings == []


def test_reassignment_does_not_hide_an_earlier_unguarded_call():
    findings = _run(_TESTDATA / "vulnerable" / "reassignment_does_not_hide_earlier_call.py")
    assert len(findings) == 1


def test_class_body_level_call_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "class_body_level_call.py")
    assert len(findings) == 1


def test_method_does_not_see_class_body_import_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "method_does_not_see_class_body_import.py")
    assert findings == []


def test_js_function_parameter_shadows_module_binding_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "js_parameter_shadows_module_binding.js")
    assert findings == []


def test_for_loop_variable_shadows_import_is_not_flagged():
    # A compound statement's nested body must be resolved against bindings
    # *after* the statement's own effect (the loop target here) is
    # applied, not the bindings from before it.
    findings = _run(_TESTDATA / "safe" / "for_loop_variable_shadows_import.py")
    assert findings == []


def test_if_body_call_is_not_double_counted():
    # A compound statement's header and its nested body must each be
    # visited exactly once, not twice via two separate traversal paths.
    findings = _run(_TESTDATA / "vulnerable" / "if_body_call_is_not_double_counted.py")
    assert len(findings) == 1


def test_with_statement_variable_shadows_import_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "with_statement_variable_shadows_import.py")
    assert findings == []


def test_js_yaml_call_with_spaced_dot_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_call_with_spaced_dot.js")
    assert len(findings) == 1


def test_function_resolves_a_later_module_import_is_flagged():
    # Python looks up a function's free variables at call time, not
    # definition time - an import placed after the def must still be
    # visible to the function's body.
    findings = _run(_TESTDATA / "vulnerable" / "function_resolves_later_module_import.py")
    assert len(findings) == 1


def test_method_resolves_a_later_module_import_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "method_resolves_later_module_import.py")
    assert len(findings) == 1


def test_method_default_sees_class_body_local_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "method_default_sees_class_body_local.py")
    assert len(findings) == 1


def test_deeply_nested_expression_does_not_crash_the_scan(tmp_path):
    # The scope-aware call traversal recurses per AST node, so a
    # pathologically deep (but entirely valid) expression must not blow
    # Python's recursion limit and abort the whole scan.
    deep_expr = " + ".join(str(i) for i in range(1200))
    deeply_nested = tmp_path / "deeply_nested.py"
    deeply_nested.write_text(f"VALUE = {deep_expr}\n")

    findings = _run(deeply_nested)

    assert findings == []


def test_reimport_clears_earlier_yaml_binding_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "reimport_clears_yaml_binding.py")
    assert findings == []


def test_parameter_annotation_executing_a_call_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "parameter_annotation_executes_call.py")
    assert len(findings) == 1
