# Suspicious scheduled task creation

A new scheduled task runs a script host, or a file from a folder any user can write to.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | medium |
| **ATT&CK** | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/suspicious_scheduled_task.yml) · [KQL](../../rules/sentinel/windows/suspicious_scheduled_task.kql) · [SPL](../../rules/splunk/windows/suspicious_scheduled_task.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

A scheduled task survives reboots and can run as SYSTEM. Attackers use it to come back after a restart and to run
something on another machine without leaving a service behind.

Technique: [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/).

## Data source and required logging

**Security event 4698.** Turn on *Object Access > Audit Other Object Access Events*.

The event carries the full task definition as XML. In `SecurityEvent` it sits inside `EventData`, so the query
extracts it first. In Splunk the Windows add-on provides it as `TaskContent`.

Watching `schtasks.exe` command lines instead would miss tasks made with PowerShell, COM or a remote call. All of
them write 4698 on the machine where the task is created.

## Detection logic in plain English

A task was created, **and** its definition mentions one of these:

- a shell, script host or living-off-the-land binary: PowerShell, `cmd.exe`, `mshta`, `wscript`, `cscript`,
  `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `msbuild`
- a folder ordinary users can write to: `\Users\Public\`, `\AppData\`, `\Windows\Temp\`, `%temp%`,
  `%appdata%`

**Blind spots:** a task that runs an attacker's own program from `Program Files` passes. Changing an existing
task is event 4702, which this rule does not read. A task hidden by deleting its security descriptor in the
registry still logs its creation.

## False positives and tuning

Updaters and admin scripts. OneDrive's updater uses `%localappdata%` and is not matched. Tune on the task name
**and** the command together. A name alone is worthless, because attackers copy real ones: the second sample below
hides under a Microsoft path.

## Triage steps

1. Read `Command` and `Arguments`. Would you expect this as a permanent job?
2. Check `RunAs`. `S-1-5-18` is SYSTEM.
3. Look at the account that created it, and whether it was a remote logon.
4. Compare the task name with the standard Windows tasks. A Microsoft path with an odd command is a red flag.
5. Decode any Base64 in the arguments.
6. Search for the same task name on other hosts.
7. Escalate if it runs as SYSTEM with a script, or pulls code from the registry or the network.

## Response actions

- Export the task (`schtasks /query /xml`) as evidence, then delete it.
- Remove the file or registry value it points to, after taking a copy.
- Investigate the account and the source host that created it.
- Look for other persistence made in the same session, such as services and Run keys.

## Test evidence

Replayed over 13,797 events from OTRF Security-Datasets (`scripts/replay.py`),
the rule matched the three attacker tasks and none of the seven made by Windows and OneDrive.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Empire persistence, PowerShell at logon as SYSTEM](../../tests/data/suspicious_scheduled_task/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/persistence/host/empire_schtasks_creation_execution_elevated_user.zip) |
| [Remote task hidden under a Microsoft path](../../tests/data/suspicious_scheduled_task/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/schtask_create.zip) |
| [OneDrive updater task](../../tests/data/suspicious_scheduled_task/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/apt29/day2/apt29_evals_day2_manual.zip) |
| [Windows Update orchestrator task](../../tests/data/suspicious_scheduled_task/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/persistence/host/empire_schtasks_creation_execution_elevated_user.zip) |
<!-- evidence:end -->
