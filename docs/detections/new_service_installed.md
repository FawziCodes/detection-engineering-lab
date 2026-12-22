# New Windows service installed

A service was installed on a Windows host.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | medium |
| **ATT&CK** | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) Windows Service (was T1031, T1050) |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/new_service_installed.yml) · [KQL](../../rules/sentinel/windows/new_service_installed.kql) · [SPL](../../rules/splunk/windows/new_service_installed.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

A service starts by itself and usually runs as SYSTEM, so one command gives an attacker both persistence and the
highest local privilege. Remote execution tools rely on it too: PsExec and smbexec create a service on the target
for each run.

Technique: [T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/).

## Data source and required logging

Two logs record the same act, and either is enough.

- **System event 7045.** On by default. It does not reliably say who installed the service.
- **Security event 4697.** Names the account. Turn on *System > Audit Security System Extension*.

In Sentinel, 4697 arrives in `SecurityEvent`. Event 7045 needs the System log collected into the `Event` table.
In Splunk both come with the Splunk Add-on for Microsoft Windows.

## Detection logic in plain English

Any 7045 or 4697, except services that Windows creates for each user at logon. Those run from
`C:\Windows\System32\svchost.exe -k <group>` and have a random suffix such as `OneSyncSvc_bac50`.

The queries add a `Suspicious` flag when the service runs PowerShell, `cmd.exe`, `rundll32`, `mshta`, or something
from a `Temp` or user folder, and sort those first. The flag helps with the order of work. It does not hide anything.

**Blind spot:** a service hosted by `svchost.exe` with a malicious DLL is excluded with the rest. Changing an
existing service leaves no install event at all.

## False positives and tuning

Every software install can create one, so expect a burst on patch day. On servers it should be rare.

A good way to tune is by rarity: alert only when a service name and path are new to the whole fleet in the last
30 days. Allow known agents by name **and** path together.

## Triage steps

1. Look at `Command`. A service that runs a shell, a script, or a file in a user or temp folder is not normal software.
2. Judge the name. `PSEXESVC` is PsExec. A string of random letters suggests an attack framework.
3. Find who did it: `Account` in 4697, or the network logon (4624 type 3) just before a 7045.
4. Check for a change ticket or software deployment at that time.
5. Look for the same service name on other hosts, which suggests someone moving sideways.
6. Take the file's hash and look it up.
7. Escalate if the command is a script or shell, or if the source of the remote logon is not an admin workstation.

## Response actions

- Stop and disable the service. Keep the file for analysis.
- Isolate the host if the service ran attacker code.
- Find the machine the install came from and investigate it as well.
- Disable the account that was used until you know how it was obtained.

## Test evidence

Replayed over 13,797 events from OTRF Security-Datasets (`scripts/replay.py`),
the rule matched 24 of 114 service events. 22 belong to the attacks: PsExec, smbexec, Meterpreter, Empire and
Covenant. The other two are one Defender driver load, recorded by both logs. All 90 per-user services were excluded.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [smbexec service running encoded PowerShell (7045)](../../tests/data/new_service_installed/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/empire_smbexec_dcerpc_smb_svcctl.zip) |
| [PsExec service (7045)](../../tests/data/new_service_installed/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip) |
| [Meterpreter getsystem service (4697)](../../tests/data/new_service_installed/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump.zip) |
| [Per-user OneSync service created at logon](../../tests/data/new_service_installed/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/persistence/host/empire_wmi_local_event_subscriptions_elevated_user.zip) |
| [Per-user credential enrollment service](../../tests/data/new_service_installed/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/persistence/host/empire_wmi_local_event_subscriptions_elevated_user.zip) |
<!-- evidence:end -->
