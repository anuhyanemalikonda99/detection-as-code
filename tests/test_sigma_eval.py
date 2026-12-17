"""Checks the evaluator itself, using a tiny rule with answers that are known in advance.

If these fail, results from test_rules.py cannot be trusted.
"""

import pytest
from sigma_eval import matches

RULE = r"""
title: Evaluator self test
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\tool.exe'
    CommandLine|contains: '100%_done'
  regex:
    CommandLine|re: 'id=[0-9]{3}'
  filter:
    ParentImage|endswith: '\trusted.exe'
  condition: selection and regex and not filter
"""

MATCH = {
    "EventID": 1,
    "Image": r"C:\a\tool.exe",
    "CommandLine": "tool 100%_done id=123",
    "ParentImage": r"C:\a\other.exe",
}


@pytest.mark.parametrize(
    "name, changes, expected",
    [
        ("exact match", {}, True),
        ("upper case still matches", {"Image": r"C:\A\TOOL.EXE"}, True),
        ("missing filter field still matches", {"ParentImage": None}, True),
        ("filter excludes the event", {"ParentImage": r"C:\a\trusted.exe"}, False),
        ("backslash is required", {"Image": r"C:\a\mytool.exe"}, False),
        ("percent and underscore are literal text", {"CommandLine": "tool 100 xdone id=123"}, False),
        ("regex must match", {"CommandLine": "tool 100%_done id=12"}, False),
        ("missing required field", {"CommandLine": None}, False),
        ("wrong event ID", {"EventID": 13}, False),
    ],
)
def test_evaluator(name, changes, expected):
    assert matches(RULE, {**MATCH, **changes}) is expected, name
