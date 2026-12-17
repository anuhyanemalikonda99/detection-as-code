# detection-as-code

[![CI](https://github.com/anuhyanemalikonda99/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/anuhyanemalikonda99/detection-as-code/actions/workflows/ci.yml)

**Problem.** Detection rules are often edited directly in a SIEM, with no review, tests or history. A small mistake can silently stop a rule from working, or flood analysts with false alerts. Rules written for one SIEM also have to be rewritten by hand for another.

**Solution.** This project keeps detections as Sigma rules in Git, and every change is automatically validated, tested, converted to Splunk SPL and Microsoft Sentinel KQL, and mapped to MITRE ATT&CK.

## How it works

```mermaid
flowchart LR
    A[Sigma rule] --> B[GitHub Actions]
    B --> C[Validate<br/>sigma check]
    C --> D[Convert<br/>Splunk SPL + Sentinel KQL]
    D --> E[Test<br/>pytest on sample events]
    E --> F[ATT&CK<br/>coverage map]
    D -. manual, in the lab .-> G[Shadow deploy<br/>Splunk reports, no alerts]
    G -. tune the rule .-> A
```

Solid arrows are automated. Dotted arrows are done by hand in the lab.

| Folder | Contents |
|---|---|
| [`detections/`](detections/) | The Sigma rules. Everything else is built from these. |
| [`tests/`](tests/) | Events each rule must match or ignore, and the pytest suite |
| [`scripts/`](scripts/) | Conversion, coverage map and shadow-mode summary |
| [`converted/`](converted/) | Generated SPL and KQL queries |
| [`coverage/`](coverage/) | Generated [coverage table](coverage/coverage.md) and [Navigator layer](coverage/attack_navigator_layer.json) |
| [`docs/`](docs/) | Guides for the manual lab work |
| [`samples/`](samples/) | Events exported from the lab VM |

## Rules

"Tests pass" counts the synthetic events in `tests/`. The shadow-mode columns stay TODO until they are [measured in the lab](docs/shadow-mode.md).

| Rule | ATT&CK technique | Tests pass | Shadow-mode hits | False positives | Tuned |
|---|---|---|---|---|---|
| [powershell_encoded_command](detections/process_creation/powershell_encoded_command.yml) | T1059.001 | 7/7 | TODO | TODO | TODO |
| [lsass_memory_dump](detections/process_creation/lsass_memory_dump.yml) | T1003.001 | 6/6 | TODO | TODO | TODO |
| [schtasks_suspicious_creation](detections/process_creation/schtasks_suspicious_creation.yml) | T1053.005 | 6/6 | TODO | TODO | TODO |
| [account_discovery_net_whoami](detections/process_creation/account_discovery_net_whoami.yml) | T1087.001, T1087.002, T1033 | 8/8 | TODO | TODO | TODO |
| [wevtutil_clear_event_log](detections/process_creation/wevtutil_clear_event_log.yml) | T1685.005 (formerly T1070.001) | 5/5 | TODO | TODO | TODO |
| [certutil_download](detections/process_creation/certutil_download.yml) | T1105 | 5/5 | TODO | TODO | TODO |
| [rundll32_suspicious_execution](detections/process_creation/rundll32_suspicious_execution.yml) | T1218.011 | 6/6 | TODO | TODO | TODO |
| [mshta_suspicious_execution](detections/process_creation/mshta_suspicious_execution.yml) | T1218.005 | 5/5 | TODO | TODO | TODO |
| [sc_suspicious_service_creation](detections/process_creation/sc_suspicious_service_creation.yml) | T1543.003 | 5/5 | TODO | TODO | TODO |
| [registry_run_key_suspicious_value](detections/registry_set/registry_run_key_suspicious_value.yml) | T1547.001 | 6/6 | TODO | TODO | TODO |
| [bitsadmin_transfer](detections/process_creation/bitsadmin_transfer.yml) | T1197 | 5/5 | TODO | TODO | TODO |
| [sc_remote_service_execution](detections/process_creation/sc_remote_service_execution.yml) | T1569.002, T1021.002 | 5/5 | TODO | TODO | TODO |

## How to run it

Needs Python 3.14 and Git. Commands are for Windows PowerShell.

```powershell
git clone https://github.com/anuhyanemalikonda99/detection-as-code.git
cd detection-as-code
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

sigma check --fail-on-error --fail-on-issues detections   # validate the rules
python scripts/convert_all.py                             # write converted/
pytest --junitxml=test-results.xml                        # test the rules
python scripts/build_coverage.py                          # write coverage/
```

The first `sigma check` downloads the ATT&CK data, so it needs internet access.

**How the tests work.** pySigma's SQLite backend turns each rule into a SQL query, which runs against the sample events in an in-memory database. This tests the rule's logic without a SIEM, locally and in CI.

**Does the pipeline catch mistakes?** Two were pushed to a temporary branch to find out:

- [Run 1](https://github.com/anuhyanemalikonda99/detection-as-code/actions/runs/50113148584): a rule with an invalid condition was stopped by `sigma check`.
- [Run 2](https://github.com/anuhyanemalikonda99/detection-as-code/actions/runs/50113280236): a valid rule with a one-character typo (`c1` instead of `cl`) passed validation and conversion, but pytest failed and named the rule and event.

## Limitations and what it missed

- **Lab data only.** Nothing here has been tested on a production network.
- **Small, synthetic samples.** Each rule has a handful of hand-written events. They show that the logic works as intended, not how often it would catch a real attack. Real lab events: TODO.
- **Tests check the Sigma logic, not the final queries.** They run as SQLite, so a conversion mistake in the SPL or KQL would not be caught by pytest.
- **Splunk validation:** TODO, see [lab-validation.md](docs/lab-validation.md).
- **KQL validation:** converted without errors, but not executed or fully reviewed yet. TODO, see [sentinel-validation.md](docs/sentinel-validation.md).
- **Known blind spots from the rule design:**
  - Most rules look for the program's file name, so a renamed copy of the tool is missed.
  - The LSASS rule sees known dump commands, not direct memory access by custom tools. It also misses ProcDump when the process ID is used instead of the name.
  - Tasks, services and log clearing done through PowerShell cmdlets or Windows APIs are missed.
  - The encoded PowerShell rule misses a Base64 string wrapped in quotes.
- **What the lab runs missed:** TODO.

## Screenshots and demo

- Passing CI run: TODO screenshot
- Failing CI run caused by a broken rule: TODO screenshot
- ATT&CK Navigator map: TODO
- Splunk search finding a simulated attack: TODO
- Demo video: TODO
