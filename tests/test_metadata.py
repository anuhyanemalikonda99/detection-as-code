"""Quality gate: every rule needs complete metadata and labelled positive and negative events."""

import json
import re
import uuid

import pytest
import yaml
from sigma_eval import ROOT, RULES

REQUIRED_FIELDS = [
    "title", "id", "status", "description", "author", "date",
    "tags", "logsource", "detection", "falsepositives", "level",
]

each_rule = pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.stem)


def test_rules_exist():
    assert RULES, "no rules found in detections/"


def test_ids_and_names_are_unique():
    ids = [yaml.safe_load(rule.read_text(encoding="utf-8")).get("id") for rule in RULES]
    names = [rule.stem for rule in RULES]
    assert len(ids) == len(set(ids)), "two rules share the same id"
    assert len(names) == len(set(names)), "two rules share the same file name"


@each_rule
def test_required_metadata(rule):
    data = yaml.safe_load(rule.read_text(encoding="utf-8"))
    missing = [field for field in REQUIRED_FIELDS if not data.get(field)]
    assert not missing, f"{rule.stem} is missing: {', '.join(missing)}"

    uuid.UUID(data["id"])  # raises an error if the id is not a valid UUID
    assert any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag) for tag in data["tags"]), (
        f"{rule.stem} has no ATT&CK technique tag"
    )


@each_rule
@pytest.mark.parametrize("kind", ["positive", "negative"])
def test_has_labelled_events(rule, kind):
    path = ROOT / "tests" / rule.stem / f"{kind}.json"
    assert path.exists(), f"{rule.stem} has no {kind}.json"

    cases = json.loads(path.read_text(encoding="utf-8"))
    assert cases, f"{rule.stem}: {kind}.json is empty"
    for case in cases:
        assert case.get("description") and case.get("event"), f"{rule.stem}: incomplete case in {kind}.json"
        # true = written by hand, false = exported from the lab VM
        assert isinstance(case.get("synthetic"), bool), f"{rule.stem}: case in {kind}.json is not labelled synthetic"
