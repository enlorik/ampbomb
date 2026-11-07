import json

from ampbomb.checks.base import Finding

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

SEVERITY_RANK = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def to_json(findings: list[Finding]) -> str:
    return json.dumps(
        [
            {
                "rule_id": f.rule_id,
                "message": f.message,
                "severity": f.severity,
                "file_path": f.file_path,
                "line": f.line,
                "column": f.column,
                "confidence": f.confidence,
            }
            for f in findings
        ],
        indent=2,
    )


def to_sarif(findings: list[Finding]) -> str:
    rule_ids = sorted({f.rule_id for f in findings})
    rules = [{"id": rule_id} for rule_id in rule_ids]

    results = [
        {
            "ruleId": f.rule_id,
            "level": _SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line, "startColumn": f.column},
                    }
                }
            ],
        }
        for f in findings
    ]

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ampbomb",
                        "informationUri": "https://github.com/enlorik/ampbomb",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def to_markdown(findings: list[Finding]) -> str:
    if not findings:
        return "# ampbomb findings\n\nNo findings.\n"

    lines = ["# ampbomb findings", ""]
    for f in findings:
        lines.append(f"## {f.rule_id} ({f.severity})")
        lines.append(f"- file: `{f.file_path}:{f.line}`")
        lines.append(f"- confidence: {f.confidence}")
        lines.append(f"- {f.message}")
        lines.append("")
    return "\n".join(lines)
