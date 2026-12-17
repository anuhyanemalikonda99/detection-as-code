# detection-as-code

Sigma rules that are validated, tested on sample events, converted to Splunk SPL and
Microsoft Sentinel KQL, and tracked on a MITRE ATT&CK map. GitHub Actions automates all of it.

## Ground rules

- Never invent results, metrics, or false-positive numbers. Anything measured must come from a
  real run by the project owner. Leave a clear TODO instead.
- Use only lab or synthetic data, never employer or real-user data. Label every synthetic sample
  as synthetic.
- Verify sigma-cli plugin and pipeline names with `sigma plugin list`, `sigma list targets` and
  `sigma list pipelines` before using them.
- Keep the code simple and commented, so every file can be explained in an interview.
- Say clearly which steps must be done by hand (VirtualBox lab with Sysmon and Splunk, optional Azure).
- Do not run attack tools on the development machine. Attack simulation happens only in the lab VM,
  using the instructions in `docs/`.

## Conventions

- One rule per file: `detections/<logsource category>/<rule_name>.yml`.
- Each rule has test events in `tests/<rule_name>/positive.json` and `negative.json`.
- `converted/` and `coverage/` are generated. Change the rule and rerun the scripts; never edit them.
- Versions in `requirements.txt` are pinned together. The Kusto backend needs pySigma 1.x, so do not
  upgrade one Sigma package alone.

## Commands (Windows, from the project root)

```powershell
.\.venv\Scripts\Activate.ps1
sigma check --fail-on-error --fail-on-issues detections
python scripts/convert_all.py
pytest --junitxml=test-results.xml
python scripts/build_coverage.py
```
