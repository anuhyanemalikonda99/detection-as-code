# Shadow mode

Shadow mode means running the detections without alerting anyone, to learn how noisy they are. Here the VM does only normal activity, so **every hit is a false positive**.

The results table is blank until this has been done in the lab.

## 1. Save each query as a report with no alert action

For each file in [`converted/splunk/`](../converted/splunk/):

1. Paste the query into Splunk Search. Make the same `source` or `index` change you needed in [lab-validation.md](lab-validation.md).
2. Choose **Save As > Report**. Do not choose Alert: a report only stores the search and notifies nobody.
3. Name it `SHADOW - <rule_name>`.
4. Leave scheduling off, and add no actions such as email or webhook.

## 2. Run normal activity for a fixed time

1. Start from a clean snapshot and run no Atomic tests during the window.
2. Write down the start time, end time and what you did:

   | Start | End | Total hours | Activity |
   |---|---|---|---|
   | | | | |

3. Choose the length before you start and keep to it, for example 8 hours over one or two days.
4. Do ordinary things: browse, install and update software, run Windows Update, use Office or a text editor, restart, map a drive, and run normal admin commands and PowerShell scripts.

## 3. Count the hits

Open each `SHADOW` report and set the time range to the exact start and end times. To get only the number, add this to the end of the query:

```spl
| stats count
```

Open each event and find the cause: which program started it (`ParentImage`), and what it was doing.

Record the numbers in a copy of [shadow-results-template.csv](shadow-results-template.csv) saved as `docs/shadow-results.csv`. Use `0` when you checked and found nothing. Leave a cell empty only when you have not measured it. Then run:

```powershell
python scripts/summarize_results.py docs/shadow-results.csv
```

## 4. Tune a noisy rule

Add the narrowest filter that explains the normal activity. Prefer a parent program and a specific command line together, because a filter on a folder or user alone gives attackers an easy way around the rule.

Example: a management agent starts PowerShell with an encoded command. In the Sigma rule:

```yaml
detection:
  # ... existing selections stay the same ...
  filter_management_agent:
    ParentImage: 'C:\Program Files\ExampleAgent\agent.exe'
  condition: all of selection_* and not filter_management_agent
```

Likely causes and a filter to start from. These are ideas to check against your real events, not results:

| Rule | Possible normal cause | Filter to consider |
|---|---|---|
| powershell_encoded_command | Management agent or developer tool | Exact `ParentImage` of that tool |
| lsass_memory_dump | Planned troubleshooting | None; investigate every hit |
| schtasks_suspicious_creation | Software installer | `ParentImage` of the installer plus the task name in `CommandLine` |
| account_discovery_net_whoami | Logon script or your own admin work | Exact `ParentCommandLine` of the script |
| wevtutil_clear_event_log | System image preparation | Exact `ParentCommandLine` of the script |
| certutil_download | Certificate list test | Your certificate server's URL in `CommandLine` |
| rundll32_suspicious_execution | Installer running a DLL from Temp | `ParentImage` of the installer plus the DLL function name |
| mshta_suspicious_execution | Internal HTA application | Exact internal URL in `CommandLine` |
| sc_suspicious_service_creation | Developer registering a test service | Service name plus path in `CommandLine` |
| registry_run_key_suspicious_value | Installer cleanup through RunOnce | `Image` of the installer plus the value name in `TargetObject` |
| bitsadmin_transfer | Old software updater | `ParentImage` plus the vendor URL in `CommandLine` |
| sc_remote_service_execution | Admin managing a server | The admin workstation in `Computer` plus the target name in `CommandLine` |

After changing a rule:

1. Add the normal event that caused the hit to `tests/<rule_name>/negative.json`, with `"synthetic": false`, so it can never come back unnoticed.
2. Run everything again:

   ```powershell
   pytest --junitxml=test-results.xml
   python scripts/convert_all.py
   python scripts/build_coverage.py
   ```

3. Update the saved report with the new query and run it over the **same** time window. That count is "hits after tuning".
4. Repeat the Atomic test for that rule, to confirm the filter did not hide the attack.

## 5. Results

| Rule | Hits | False positives | Cause | Tuning change | Hits after tuning |
|---|---|---|---|---|---|
| powershell_encoded_command | | | | | |
| lsass_memory_dump | | | | | |
| schtasks_suspicious_creation | | | | | |
| account_discovery_net_whoami | | | | | |
| wevtutil_clear_event_log | | | | | |
| certutil_download | | | | | |
| rundll32_suspicious_execution | | | | | |
| mshta_suspicious_execution | | | | | |
| sc_suspicious_service_creation | | | | | |
| registry_run_key_suspicious_value | | | | | |
| bitsadmin_transfer | | | | | |
| sc_remote_service_execution | | | | | |
