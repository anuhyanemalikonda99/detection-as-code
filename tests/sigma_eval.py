"""Helper that answers one question: does this Sigma rule match this event?

How it works:
1. pySigma's SQLite backend converts the rule into a SQL query.
2. The event is stored as a single row in a temporary in-memory database.
3. The query runs. If it returns the row, the rule matched.

No SIEM is needed. This tests the rule's logic, not the final SPL or KQL text.
"""

import re
import sqlite3
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline

ROOT = Path(__file__).resolve().parent.parent
RULES = sorted((ROOT / "detections").rglob("*.yml"))


def quote(name):
    """Quote a column name for SQL."""
    return '"' + name.replace('"', '""') + '"'


def rule_to_sql(rule_text):
    """Convert one Sigma rule (YAML text) to SQL.

    The sysmon pipeline adds the event ID, for example EventID=1 for process_creation,
    so an event of the wrong type does not match.
    """
    backend = sqliteBackend(sysmon_pipeline())
    queries = backend.convert(SigmaCollection.from_yaml(rule_text))
    assert len(queries) == 1, "expected exactly one query per rule"
    return queries[0]


def matches(rule_text, event):
    """Return True if the rule matches the event (a dict of field names and values)."""
    sql = rule_to_sql(rule_text)

    # Every field the rule uses needs a column. Fields missing from the event stay NULL.
    rule_fields = re.findall(r"\b([A-Za-z]\w*)\s*(?:=|LIKE|REGEXP)", sql)
    columns = sorted(set(rule_fields) | set(event))

    database = sqlite3.connect(":memory:")
    try:
        # SQLite has no built-in regular expressions, so use Python's
        database.create_function(
            "REGEXP", 2, lambda pattern, value: value is not None and re.search(pattern, str(value)) is not None
        )
        database.execute(f"CREATE TABLE logs ({', '.join(quote(c) for c in columns)})")
        placeholders = ", ".join("?" for _ in columns)
        database.execute(f"INSERT INTO logs VALUES ({placeholders})", [event.get(c) for c in columns])
        return database.execute(sql).fetchone() is not None
    finally:
        database.close()
