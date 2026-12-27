"""Verify outputs from live action invocations in the GitHub runner matrix."""

import json
import os
from pathlib import Path


def load(variable):
    path = Path(os.environ[variable]).resolve(strict=True)
    path.relative_to(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True))
    text = path.read_text(encoding="utf-8")
    for value in ("Example Writer", "sample", "pkg:", "bom-ref", "assessment", "evidence"):
        assert value not in text
    return json.loads(text)


assert os.environ["ALLOWED_GATE"] == "ALLOW"
assert os.environ["ALLOWED_CODE"] == "0"
assert os.environ["BLOCKED_OUTCOME"] == "failure"
assert os.environ["REPORT_GATE"] == "BLOCK"
assert os.environ["REPORT_CODE"] == "1"

summary = load("REPORT_PATH")
assert summary["gate"] == "BLOCK"
assert summary["exitCode"] == 1
assert summary["checks"]["FAILED"] == 9
assert summary["checks"]["WARNING"] == 4
assert summary["checks"]["REVIEW_REQUIRED"] == 2

sarif = load("SARIF_PATH")
assert sarif["version"] == "2.1.0"
run = sarif["runs"][0]
rows = run["results"]
assert len(rows) == 15
assert sum(row["level"] == "error" for row in rows) == 9
rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
assert "cra/CRA-003" in rules
for row in rows:
    assert row["ruleId"] in rules
    location = row["locations"][0]["physicalLocation"]
    assert location == {"artifactLocation": {"uri": "tests/author.json"}}

assert len(rules) == len(run["tool"]["driver"]["rules"])
invalid = load("INVALID_REPORT")
assert invalid["gate"] == "BLOCK"
assert invalid["statuses"]["format"] == "INVALID"
assert invalid["statuses"]["cisa"] == "NOT_ASSESSED"
assert invalid["statuses"]["bsi"] == "FORMAT_REJECTED"
rows = load("INVALID_SARIF")["runs"][0]["results"]
assert len(rows) == 3
assert "format/schemaValidation" in {row["ruleId"] for row in rows}
