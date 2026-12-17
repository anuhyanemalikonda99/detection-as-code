"""Print false-positive counts from a shadow-mode results CSV.

Usage: python scripts/summarize_results.py docs/shadow-results.csv

The CSV has the columns in docs/shadow-results-template.csv. Empty cells are shown as
"TODO" and left out of the totals, so an unmeasured rule never looks like a rule with 0 hits.
"""

import csv
import sys

NUMBER_COLUMNS = ["hits", "false_positives", "hits_after_tuning"]


def read_number(row, column):
    """Return the cell as a whole number, or None if it is empty."""
    text = (row.get(column) or "").strip()
    if not text:
        return None
    if not text.isdigit():
        sys.exit(f"ERROR: {row['rule']}: {column} must be a whole number, got '{text}'")
    return int(text)


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python scripts/summarize_results.py <results.csv>")

    # utf-8-sig also reads files saved by Excel, which adds a hidden marker at the start
    with open(sys.argv[1], newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        missing = [c for c in ["rule", *NUMBER_COLUMNS] if c not in (reader.fieldnames or [])]
        if missing:
            sys.exit(f"ERROR: missing columns: {', '.join(missing)}")
        rows = list(reader)

    totals = dict.fromkeys(NUMBER_COLUMNS, 0)
    measured = dict.fromkeys(NUMBER_COLUMNS, 0)

    print(f"{'Rule':<38}{'Hits':>8}{'False pos.':>12}{'After tuning':>14}")
    for row in rows:
        numbers = {column: read_number(row, column) for column in NUMBER_COLUMNS}
        hits, false_positives = numbers["hits"], numbers["false_positives"]
        if hits is not None and false_positives is not None and false_positives > hits:
            sys.exit(f"ERROR: {row['rule']}: more false positives than hits")

        for column, number in numbers.items():
            if number is not None:
                totals[column] += number
                measured[column] += 1
        cells = ["TODO" if number is None else number for number in numbers.values()]
        print(f"{row['rule']:<38}{cells[0]:>8}{cells[1]:>12}{cells[2]:>14}")

    print("\nOverall (measured rules only)")
    for column in NUMBER_COLUMNS:
        total = totals[column] if measured[column] else "TODO"
        print(f"  {column.replace('_', ' ')}: {total} ({measured[column]} of {len(rows)} rules measured)")


if __name__ == "__main__":
    main()
