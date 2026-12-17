"""Validate every Sigma rule and convert it to Splunk SPL and Sentinel KQL.

Run from anywhere:  python scripts/convert_all.py
Output:             converted/splunk/<rule>.spl and converted/kql/<rule>.kql

Any error stops the script with a non-zero exit code, which makes the CI job fail.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "detections"

# The pipelines translate generic Sigma names into the names each SIEM uses.
# All names were checked with "sigma list targets" and "sigma list pipelines".
TARGETS = {
    "Splunk SPL": {
        "target": "splunk",
        # sysmon: process_creation -> Sysmon EventID 1, registry_set -> EventID 13
        # splunk_windows: adds the Splunk source and renames EventID to EventCode
        "pipelines": ["sysmon", "splunk_windows"],
        "folder": ROOT / "converted" / "splunk",
        "extension": ".spl",
    },
    "Sentinel KQL": {
        "target": "kusto",
        # sentinel_asim: maps to the Sentinel ASIM tables imProcessCreate and imRegistry
        "pipelines": ["sentinel_asim"],
        "folder": ROOT / "converted" / "kql",
        "extension": ".kql",
    },
}


def run_sigma(*args):
    """Run sigma-cli and return its result. "-m sigma.cli.main" uses the current Python's copy."""
    command = [sys.executable, "-X", "utf8", "-m", "sigma.cli.main", *map(str, args)]
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8")


def fail(message, result=None):
    """Print what went wrong and stop with exit code 1."""
    print(f"ERROR: {message}", file=sys.stderr)
    if result is not None:
        print(result.stdout, result.stderr, sep="\n", file=sys.stderr)
    sys.exit(1)


def main():
    rules = sorted(RULES_DIR.rglob("*.yml"))
    if not rules:
        fail(f"no rules found in {RULES_DIR}")

    # Step 1: validate all rules before converting any of them
    result = run_sigma("check", "--fail-on-error", "--fail-on-issues", RULES_DIR)
    if result.returncode != 0:
        fail("sigma check found problems", result)
    print(f"sigma check passed for {len(rules)} rules")

    # Step 2: convert every rule for every target
    for name, settings in TARGETS.items():
        folder = settings["folder"]
        folder.mkdir(parents=True, exist_ok=True)

        # Remove old output so a deleted or renamed rule leaves nothing behind
        for old_file in folder.glob("*" + settings["extension"]):
            old_file.unlink()

        for rule in rules:
            output = folder / (rule.stem + settings["extension"])
            pipeline_args = []
            for pipeline in settings["pipelines"]:
                pipeline_args += ["-p", pipeline]

            result = run_sigma("convert", "-t", settings["target"], *pipeline_args, "-o", output, rule)
            if result.returncode != 0:
                fail(f"{name} conversion failed for {rule.name}", result)
            if not output.exists() or not output.read_text(encoding="utf-8").strip():
                fail(f"{name} conversion of {rule.name} produced no query", result)

        print(f"{name}: {len(rules)} rules converted to {folder.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
