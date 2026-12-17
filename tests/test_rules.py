"""Runs every rule against its own sample events.

tests/<rule_name>/positive.json: events the rule MUST match
tests/<rule_name>/negative.json: normal events the rule must NOT match
"""

import json

import pytest
from sigma_eval import ROOT, RULES, matches


def load_cases():
    """Build one test per event. The test ID shows the rule and event, e.g. mshta-positive-1."""
    cases = []
    for rule in RULES:
        for kind in ("positive", "negative"):
            path = ROOT / "tests" / rule.stem / f"{kind}.json"
            if not path.exists():
                continue  # test_metadata.py reports missing files
            for number, case in enumerate(json.loads(path.read_text(encoding="utf-8")), start=1):
                cases.append(pytest.param(rule, kind, case, id=f"{rule.stem}-{kind}-{number}"))
    return cases


@pytest.mark.parametrize("rule, kind, case", load_cases())
def test_rule(rule, kind, case):
    matched = matches(rule.read_text(encoding="utf-8"), case["event"])
    should_match = kind == "positive"
    assert matched == should_match, (
        f"\nRule:     {rule.stem}"
        f"\nEvent:    {case['description']} ({kind}.json)"
        f"\nExpected: {'match' if should_match else 'no match'}"
        f"\nGot:      {'match' if matched else 'no match'}"
    )
