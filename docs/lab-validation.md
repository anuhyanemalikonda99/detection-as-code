# Lab validation

Goal: run a safe attack simulation for each rule in the lab VM and record whether the converted Splunk query finds it.

**Run everything on this page inside the lab VM only, never on your normal PC.** The results table is blank until these steps have been done.

## 1. Prepare the VM

1. Take a VirtualBox snapshot called `before-atomic`. One test clears the System event log and one dumps LSASS memory, so you need a way back.
2. Confirm that Sysmon events reach Splunk. Set the time range to the last 15 minutes and run:

   ```spl
   index=* source="*Sysmon/Operational" | stats count by index, source, EventCode
   ```

   - You need `EventCode` 1 (process creation) and 13 (registry value set).
   - **Check the `source` value.** The converted queries expect `WinEventLog:Microsoft-Windows-Sysmon/Operational`. If yours starts with `XmlWinEventLog:`, change that one word at the start of each query. Otherwise every search returns nothing.
   - If the events are not in an index you search by default, add `index=<name>` to the start of each query.
3. If `EventCode` 13 is missing, your Sysmon configuration must log changes to the `CurrentVersion\Run` registry keys.
4. Install [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam/wiki) in the VM, following its wiki. In PowerShell as administrator:

   ```powershell
   Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser
   IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
   Install-AtomicRedTeam -getAtomics
   ```

Microsoft Defender may block some tests before the process starts, which can mean no Sysmon event. Write that in the notes. If you turn Defender off, do it only in this VM and restore the snapshot afterwards.

## 2. Run each test

For every test, look at what it does, run it, then clean up:

```powershell
Invoke-AtomicTest T1218.005 -TestNumbers 2 -ShowDetails
Invoke-AtomicTest T1218.005 -TestNumbers 2
Invoke-AtomicTest T1218.005 -TestNumbers 2 -Cleanup
```

Test numbers were read from the Atomic Red Team repository on 2026-12-17. They can change, so compare the name shown by `-ShowDetails` with the name below.

| Rule | Command to run in the VM | Test name | Event to expect in Splunk |
|---|---|---|---|
| powershell_encoded_command | `Invoke-AtomicTest T1059.001 -TestNumbers 17` | PowerShell Command Execution | EventCode 1, `powershell.exe -e JgAg...` |
| lsass_memory_dump | `Invoke-AtomicTest T1003.001 -TestNumbers 2` | Dump LSASS.exe Memory using comsvcs.dll | EventCode 1, `rundll32.exe ... comsvcs.dll, MiniDump` |
| schtasks_suspicious_creation | `Invoke-AtomicTest T1053.005 -TestNumbers 2` | Scheduled task Local | EventCode 1, `SCHTASKS /Create ... cmd.exe` |
| account_discovery_net_whoami | `Invoke-AtomicTest T1087.001 -TestNumbers 8` | Enumerate all accounts on Windows (Local) | EventCode 1, `net user` and `net localgroup` |
| account_discovery_net_whoami | `Invoke-AtomicTest T1033 -TestNumbers 6` | System Discovery - SocGholish whoami | EventCode 1, `whoami.exe /all` |
| wevtutil_clear_event_log | `Invoke-AtomicTest T1685.005 -TestNumbers 1` | Clear Logs | EventCode 1, `wevtutil cl System` |
| certutil_download | `Invoke-AtomicTest T1105 -TestNumbers 7` | certutil download (urlcache) | EventCode 1, `certutil -urlcache -split -f https://...` |
| rundll32_suspicious_execution | `Invoke-AtomicTest T1218.011 -TestNumbers 2` | Rundll32 execute VBscript command | EventCode 1, `rundll32 vbscript:...` (tries to open Calculator) |
| mshta_suspicious_execution | `Invoke-AtomicTest T1218.005 -TestNumbers 2` | Mshta executes VBScript to execute malicious command | EventCode 1, `mshta vbscript:Execute(...)` |
| sc_suspicious_service_creation | `Invoke-AtomicTest T1569.002 -TestNumbers 1` | Execute a Command as a Service | EventCode 1, `sc.exe create ARTService binPath= ... cmd.exe /c powershell.exe ...` |
| registry_run_key_suspicious_value | `Invoke-AtomicTest T1547.001 -TestNumbers 1 -InputArgs @{ "command_to_execute" = "C:\Users\Public\atomic-test.exe" }` | Reg Key Run | EventCode 13, `Details` = `C:\Users\Public\atomic-test.exe` |
| bitsadmin_transfer | `Invoke-AtomicTest T1197 -TestNumbers 1` | Bitsadmin Download (cmd) | EventCode 1, `bitsadmin.exe /transfer /Download ... https://...` |
| sc_remote_service_execution | `Invoke-AtomicTest T1543.003 -TestNumbers 5 -GetPrereqs`, then the same without `-GetPrereqs` | Remote Service Installation CMD | EventCode 1, `sc.exe \\localhost create ...` |

Notes on specific tests:

- **lsass_memory_dump:** the dump file holds the VM's real credentials. Run `-Cleanup` straight away. Never copy the file out of the VM or commit it.
- **wevtutil_clear_event_log:** this clears the VM's System log and cannot be undone except with the snapshot.
- **registry_run_key_suspicious_value:** the default test value is `C:\Path\AtomicRedTeam.exe`, which the rule correctly ignores. The custom value above points to a file that does not exist, so nothing starts at logon.
- **sc_suspicious_service_creation:** T1543.003 test 2 looks like the obvious choice, but its service program is in the Atomic Red Team folder, which the rule does not treat as suspicious.
- **sc_remote_service_execution:** the test targets `\\localhost`, so it shows the command line pattern but not real movement between two computers.

## 3. Search in Splunk

Each query is in [`converted/splunk/`](../converted/splunk/), named after the rule. On your PC, copy one to the clipboard from the project folder:

```powershell
Get-Content converted\splunk\mshta_suspicious_execution.spl | Set-Clipboard
```

Paste it into Splunk Search, set the time range to the last 15 minutes and take a screenshot that shows the query, time range and event.

## 4. Export the matching events

1. Add this to the end of the search. Use `TargetObject, Details` instead of `CommandLine, ParentImage` for the registry rule.

   ```spl
   | table _time, EventCode, Image, CommandLine, ParentImage, User, Computer
   ```

2. Click **Export** above the results, choose **JSON**, and save it as `samples/<rule_name>.json`.
3. Read the file before committing it. It must contain only lab names and data.
4. To use a real event as a test, add it to `tests/<rule_name>/positive.json` in the format already used there. Rename `EventCode` to `EventID`, write its value as a number, and set `"synthetic": false`. Then run `pytest`.

## 5. Results

Fill this in from your own runs. Use yes or no for "Event seen", meaning the converted query returned the event.

| Rule | Test run (date) | Event seen (yes/no) | Screenshot filename | Notes |
|---|---|---|---|---|
| powershell_encoded_command | | | | |
| lsass_memory_dump | | | | |
| schtasks_suspicious_creation | | | | |
| account_discovery_net_whoami (net) | | | | |
| account_discovery_net_whoami (whoami) | | | | |
| wevtutil_clear_event_log | | | | |
| certutil_download | | | | |
| rundll32_suspicious_execution | | | | |
| mshta_suspicious_execution | | | | |
| sc_suspicious_service_creation | | | | |
| registry_run_key_suspicious_value | | | | |
| bitsadmin_transfer | | | | |
| sc_remote_service_execution | | | | |

When you finish, restore the `before-atomic` snapshot so that test leftovers do not affect shadow mode.
