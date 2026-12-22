# LSASS process memory access

A process opened LSASS with the right to read its memory.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | high |
| **ATT&CK** | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) LSASS Memory |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/lsass_memory_access.yml) · [KQL](../../rules/sentinel/windows/lsass_memory_access.kql) · [SPL](../../rules/splunk/windows/lsass_memory_access.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

LSASS keeps the credentials of signed-in users in memory. Reading it gives an attacker password hashes and
Kerberos tickets, which is how one infected laptop turns into control of a domain. Mimikatz, ProcDump, comsvcs.dll
and NanoDump all end up opening the same process.

Technique: [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/).

## Data source and required logging

**Sysmon event 10 (ProcessAccess).** Sysmon does not log it by default. The configuration needs a
`ProcessAccess` rule that includes `lsass.exe` as the target. Restrict it to that target, since logging every
process access floods the log.

- **Splunk:** Splunk Add-on for Sysmon.
- **Sentinel:** the Sysmon operational log in the `Event` table. The query also reads `DeviceEvents` from
  Defender for Endpoint, where the same thing is called `OpenProcessApiCall`.

## Detection logic in plain English

The target is `lsass.exe` and the granted access includes `PROCESS_VM_READ`, the bit `0x10`.

Most lists of "bad" access masks name a few known values. This rule tests the bit itself. In hexadecimal, that
bit is set exactly when the second digit from the right is odd, which a short regular expression can check. So
`0x1010`, `0x1410`, `0x1438` and `0x1fffff` all match, and `0x1000` or `0x1400`, which only query information,
do not.

A few Windows processes read LSASS as part of their job (`csrss`, `wininit`, `WmiPrvSE`, Defender). They are
excluded by full path, so a copy in another folder still alerts.

**Blind spot:** a driver, or a dump taken from a process snapshot, can avoid the handle Sysmon looks for.

## False positives and tuning

Security agents are the main source. Allow each one by its full path in a folder only administrators can write
to. Backup and monitoring agents come second.

`wsmprovhost.exe` shows up when someone uses PowerShell remoting. It is left in on purpose, because remote
Mimikatz looks exactly like that.

## Triage steps

1. Look at `SourceImage`. Is it a known security product in its normal folder, or something in `Temp`, `Downloads` or a user profile?
2. Check the access mask. `0x1010` and `0x1410` are typical for Mimikatz, and `0x1fffff` for a full dump.
3. Read the call trace. `dbgcore.dll` or `dbghelp.dll` means a memory dump was written. `UNKNOWN` means code that no file on disk backs.
4. Look for a new `.dmp` file or other large file written by the same process.
5. Find out who was signed in to the host. Those are the accounts at risk.
6. Check for new sign-ins with those accounts from this host in the hours after.
7. Escalate immediately unless the process is a confirmed security tool.

## Response actions

- Isolate the host.
- Reset the passwords of everyone who was signed in, administrators first.
- If a domain administrator was signed in, start the plan for a compromised domain, including the krbtgt reset.
- Turn on LSA protection and Credential Guard to make the next attempt harder.

## Test evidence

Replayed over 13,797 events from OTRF Security-Datasets (`scripts/replay.py`),
the rule matched 46 of 6,877 LSASS handle events, from 21 attack recordings. The rest were
Windows and Azure agents asking for basic information.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [ProcDump, full access](../../tests/data/lsass_memory_access/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/LSASS_campaign_02/metasploit_procdump_lsass_memory_dump.zip) |
| [NanoDump, 0x1010](../../tests/data/lsass_memory_access/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/LSASS_campaign_07/metasploit_nanodump_lsass_memory_dump.zip) |
| [comsvcs.dll MiniDump through rundll32](../../tests/data/lsass_memory_access/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip) |
| [svchost asks for limited information only](../../tests/data/lsass_memory_access/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip) |
| [wininit starts LSASS with full access at boot](../../tests/data/lsass_memory_access/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip) |
| [Azure guest agent, limited information only](../../tests/data/lsass_memory_access/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/covenant_wmi_wbemcomn_dll_hijack.zip) |
<!-- evidence:end -->
