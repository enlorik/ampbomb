import json

from ampbomb.checks.base import Finding
from ampbomb.report import to_sarif


def test_to_sarif_empty_findings_is_valid_sarif_with_zero_results():
    sarif = json.loads(to_sarif([]))

    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "ampbomb"


def test_to_sarif_one_finding_produces_one_result_with_rule_id_and_location():
    finding = Finding(
        rule_id="ampbomb-redos-001",
        message="catastrophic backtracking in regex",
        severity="high",
        file_path="src/app.py",
        line=42,
        column=5,
    )

    sarif = json.loads(to_sarif([finding]))
    results = sarif["runs"][0]["results"]

    assert len(results) == 1
    result = results[0]
    assert result["ruleId"] == "ampbomb-redos-001"
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/app.py"
    assert location["region"]["startLine"] == 42
    assert location["region"]["startColumn"] == 5
