# Security event log cleared

The Windows Security log on a host was emptied.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | high |
| **ATT&CK** | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Clear Windows Event Logs (was T1070.001) |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/security_log_cleared.yml) · [KQL](../../rules/sentinel/windows/security_log_cleared.kql) · [SPL](../../rules/splunk/windows/security_log_cleared.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

An attacker who clears the Security log removes the local record of logons, new accounts and process starts.
Almost nobody does this in normal work, so a single event is worth a look.

Technique: [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/), known as T1070.001
before ATT&CK v19.

## Data source and required logging

**Security event 1102.** Windows always writes it, and no audit policy can turn it off. It is the first record in
the emptied log.

The event is only useful if logs leave the host quickly. Forward them continuously, so everything up to the
clearing is already in the SIEM.

## Detection logic in plain English

Event ID 1102 in the Security log.

The log matters as much as the number. Other Windows logs use 1102 for unrelated things, for example the Remote
Desktop client. Clearing any other log is event 104 in the System log, which this rule leaves alone.

**Blind spot:** stopping the event log service, or suspending its threads, silences logging without an 1102. A
host that suddenly goes quiet deserves its own alert.

## False positives and tuning

Preparing golden images and resetting test machines. Exclude those hosts by name or by the build account. If a
script archives and clears the log on a schedule, change the script: let the log roll over instead.

## Triage steps

1. See who cleared it (`Account`) and from which session (`LogonId`).
2. Ask that person. If it was planned, there should be a reason they can name.
3. Read the SIEM's copy of that host's logs for the hour before the clearing. That is what someone wanted gone.
4. Follow the same `LogonId` to see where the session came from.
5. Check whether other hosts were cleared around the same time.
6. Escalate unless a named person confirms it and the hour before is clean.

## Response actions

- Isolate the host if the clearing is unexplained.
- Preserve what is left: the other event logs, Prefetch, and a memory image if you can.
- Disable the account that did it until you have spoken to its owner.
- Confirm the host is still sending logs.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Security log cleared by a domain user](../../tests/data/security_log_cleared/true_positive.json) | alert | real, [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/Defense%20Evasion/DE_1102_security_log_cleared.evtx) |
| [Same event ID from the RDP client log, which means something else](../../tests/data/security_log_cleared/false_positive.json) | no alert | synthetic |
| [A different log was cleared (System 104)](../../tests/data/security_log_cleared/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/auditpol_system_user_auditpolicy_modification.zip) |
<!-- evidence:end -->
