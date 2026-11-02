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


def test_file_with_no_recursion_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "no_recursion.py")
    assert findings == []


def test_method_based_self_recursion_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "method_recursion.py")
    assert len(findings) == 1
    assert findings[0].confidence == "high"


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
