import time
from pathlib import Path

from ampbomb.checks.decompression.check import DecompressionBombCheck

_TESTDATA = Path(__file__).parent.parent / "testdata" / "decompression"


def _run(file_path: Path):
    return DecompressionBombCheck().run(file_path)


def test_unbounded_zstd_decompressobj_loop_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "zstd_loop.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "decompression.unbounded-window-decompress"


def test_zstd_with_window_cap_and_running_size_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "zstd_loop.py")
    assert findings == []


def test_zstd_window_cap_alone_does_not_suppress_the_finding():
    # max_window_size only bounds decoder memory for the sliding window, not
    # total decompressed output, so it must never be treated as a substitute
    # for an actual running-size check.
    findings = _run(_TESTDATA / "vulnerable" / "zstd_window_cap_without_size_guard.py")
    assert len(findings) == 1


def test_zstd_with_running_size_guard_breaking_loop_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "zstd_running_size_guard.py")
    assert findings == []


def test_unbounded_brotli_decompress_loop_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "brotli_loop.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "decompression.unbounded-window-decompress"


def test_brotli_with_running_size_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "brotli_loop.py")
    assert findings == []


def test_gzip_decompress_loop_with_no_size_cap_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "gzip_loop.py")
    assert any(f.rule_id == "decompression.unbounded-stdlib-decompress" for f in findings)


def test_gzip_decompress_loop_with_size_cap_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "gzip_loop.py")
    assert findings == []


def test_zip_extractall_loop_with_no_size_cap_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "zip_extractall.py")
    assert any(f.rule_id == "decompression.unbounded-stdlib-decompress" for f in findings)


def test_zip_extractall_loop_with_entry_size_check_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "zip_extractall.py")
    assert findings == []


def test_bz2_decompress_loop_with_no_size_cap_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "bz2_loop.py")
    assert any(f.rule_id == "decompression.unbounded-stdlib-decompress" for f in findings)


def test_bz2_decompress_loop_with_size_cap_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "bz2_loop.py")
    assert findings == []


def test_js_brotli_decompress_with_no_guard_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "brotli_loop.js")
    assert any(f.rule_id == "decompression.unbounded-window-decompress" for f in findings)


def test_js_brotli_with_running_size_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "brotli_loop.js")
    assert findings == []


def test_js_zstd_decompress_with_no_guard_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "zstd_loop.js")
    assert any(f.rule_id == "decompression.unbounded-window-decompress" for f in findings)


def test_js_zstd_with_running_size_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "zstd_loop.js")
    assert findings == []


def test_unrelated_guard_in_same_loop_does_not_suppress_finding():
    findings = _run(_TESTDATA / "vulnerable" / "brotli_unrelated_guard.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "decompression.unbounded-window-decompress"


def test_js_file_using_both_brotli_and_zstd_flags_the_unguarded_one():
    findings = _run(_TESTDATA / "vulnerable" / "js_mixed_brotli_zstd.js")
    assert len(findings) == 1
    assert "zstd" in findings[0].message


def test_unrelated_process_call_is_not_misclassified_as_brotli():
    findings = _run(_TESTDATA / "safe" / "brotli_unrelated_receiver.py")
    assert findings == []


def test_a_window_cap_on_one_instance_does_not_suppress_an_unrelated_one():
    # Window caps don't suppress findings at all anymore (they're not a real
    # output limit), so both the nominally "bounded" and the unbounded
    # instance here are expected to be flagged independently.
    findings = _run(
        _TESTDATA / "vulnerable" / "zstd_capped_instance_does_not_cover_uncapped.py"
    )
    assert len(findings) == 2


def test_unguarded_instance_is_flagged_despite_a_guarded_sibling_sharing_its_local_names():
    findings = _run(
        _TESTDATA / "vulnerable" / "zstd_same_local_names_different_functions.py"
    )
    assert len(findings) == 1


def test_brotli_running_size_guard_that_raises_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "brotli_running_size_guard_raises.py")
    assert findings == []


def test_js_zstd_running_size_guard_that_throws_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "zstd_loop_guard_raises.js")
    assert findings == []


def test_js_brotli_with_max_output_length_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "brotli_max_output_length.js")
    assert findings == []


def test_brotli_from_import_constructor_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "brotli_from_import.py")
    assert len(findings) == 1


def test_max_output_length_set_to_undefined_does_not_suppress_the_finding():
    findings = _run(_TESTDATA / "vulnerable" / "brotli_max_output_length_undefined.js")
    assert len(findings) == 1


def test_unrelated_decompress_method_is_not_misclassified_as_zstd():
    findings = _run(_TESTDATA / "safe" / "zstd_unrelated_decompress_method.js")
    assert findings == []


def test_zstd_namespace_binding_decompress_call_is_flagged():
    # `const zstd = require("@mongodb-js/zstd")` then `zstd.decompress(...)`
    # is the same package call as the destructured `decompress(...)` form,
    # just qualified - must not be excluded as if it were some unrelated
    # object's own `.decompress()` method.
    findings = _run(_TESTDATA / "vulnerable" / "zstd_namespace_binding.js")
    assert len(findings) == 1
    assert "zstd" in findings[0].message


def test_brotli_module_level_decompressor_used_in_a_function_is_flagged():
    # The decompressor is constructed at module scope and read as a closure
    # inside the function with no local reassignment - a real binding, not
    # a scope the per-function-only search used to miss.
    findings = _run(_TESTDATA / "vulnerable" / "brotli_module_level_decompressor.py")
    assert len(findings) == 1


def test_local_shadow_of_a_module_level_decompressor_name_is_not_flagged():
    # The function's own `decompressor` reassigns the name to an unrelated
    # object - it must not inherit the module-level brotli binding just
    # because they share a name.
    findings = _run(_TESTDATA / "safe" / "brotli_local_shadow_of_module_level_name.py")
    assert findings == []


def test_scanning_many_unrelated_functions_does_not_blow_up(tmp_path):
    # Rescanning the whole file for every attribute call (including
    # unrelated ones like logger.info()) made this quadratic - 500 simple
    # functions used to take ~8.6s.
    n = 500
    functions = "\n\n".join(f'def f{i}():\n    logger.info("hi {i}")' for i in range(n))
    source_path = tmp_path / "many_functions.py"
    source_path.write_text(f"import brotli\n\n{functions}\n")

    start = time.monotonic()
    findings = DecompressionBombCheck().run(source_path)
    elapsed = time.monotonic() - start

    assert elapsed < 2.0
    assert findings == []
