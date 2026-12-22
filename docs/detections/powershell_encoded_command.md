# Encoded or obfuscated PowerShell command line

PowerShell was started with an encoded command, or with code in the command line that decodes a payload.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | medium |
| **ATT&CK** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell (was T1086), [T1027.010](https://attack.mitre.org/techniques/T1027/010/) Command Obfuscation |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/powershell_encoded_command.yml) · [KQL](../../rules/sentinel/windows/powershell_encoded_command.kql) · [SPL](../../rules/splunk/windows/powershell_encoded_command.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

PowerShell accepts a whole script as one Base64 argument (`-EncodedCommand`). That exists to avoid quoting
problems, and it also hides the script from anyone reading process logs. Empire, Cobalt Strike and most
commodity loaders launch their first stage this way, so it is one of the earliest visible signs of an intrusion.

The technique is [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), with
[T1027.010 Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/) for the encoding.

## Data source and required logging

**Splunk:** Sysmon event 1, collected with the Splunk Add-on for Sysmon (`XmlWinEventLog`).

**Sentinel:** either source is enough, and the query reads both.

- Security event 4688 through the Windows Security Events connector. Turn on *Audit Process Creation*, and
  the policy *Include command line in process creation events*. Without the second one `CommandLine` is empty
  and this rule sees nothing.
- `DeviceProcessEvents` from Defender for Endpoint, which has the command line by default.

## Detection logic in plain English

The process is `powershell.exe` or `pwsh.exe`, by path or by the original file name in its version info (so a
renamed copy still counts), **and** one of these is true:

- The command line has `-e`, `-ec`, `-en` or anything starting with `-enc`. PowerShell accepts every
  abbreviation, and it accepts `/` and three Unicode dashes in place of the hyphen, so all of those are covered.
- The command line decodes or decompresses something itself: `FromBase64String`, `DeflateStream`,
  `GzipStream`, `-bxor` or `[char[]]`.

`-ep` and `-ExecutionPolicy` also start with `-e` and do not match, because the short flags need a space after
them.

**Blind spots:** event 4688 has no original file name, so a renamed PowerShell is missed in that source.
Code that is obfuscated inside a script file or an interactive session never reaches the command line. Script
block logging (event 4104) covers that.

## False positives and tuning

Management tools are the main source. Ansible, Intune, SCCM and several RMM agents wrap their scripts in
`-EncodedCommand`. The Azure guest configuration agent is already excluded by its parent process.

Tune on the **parent process path** together with the account, never on the encoded text, which changes with
every script version. Do not exclude a whole tool by file name alone, since an attacker can pick that name.

## Triage steps

1. Read the `Decoded` column (KQL). In Splunk, decode `encoded_payload` from Base64 as UTF-16LE. Never run it.
2. Look at the parent. An Office program, a browser, `wmiprvse.exe`, `mshta.exe` or a service points to an attack. A management agent points to routine work.
3. Check the account and host. Is this someone who runs scripts, on a machine where that is normal?
4. In the decoded text, look for a download, a URL or IP address, `IEX`, or a second layer of Base64.
5. Search the last 24 hours for the same payload on other hosts.
6. Check what the process did next: child processes, network connections, new files in `Temp` or `AppData`.
7. Escalate if the payload downloads or injects code, or if you cannot tie it to a known tool within a few minutes.

## Response actions

- Isolate the host if the payload is malicious or still unexplained.
- Block the URLs and IP addresses taken from the payload.
- Reset the password of the account that ran it, and revoke its sessions.
- Collect the script block log (4104) and the parent file for analysis before cleaning up.

## Test evidence

Replayed over 13,797 process, LSASS, service, task and log-clear events from OTRF Security-Datasets
(`scripts/replay.py`), the rule matched 19 times in 14 recordings, every time on attack tooling.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Empire launcher with -enc](../../tests/data/powershell_encoded_command/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/privilege_escalation/host/empire_uac_shellapi_fodhelper.zip) |
| [Inline decode and decompress, no -enc flag](../../tests/data/powershell_encoded_command/true_positive.json) | alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/covenant_psremoting_grunt.zip) |
| [PowerShell with a plain -command](../../tests/data/powershell_encoded_command/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip) |
| [Windows compatibility check with -ExecutionPolicy, which also starts with -e](../../tests/data/powershell_encoded_command/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump.zip) |
| [Azure guest configuration agent runs an encoded script](../../tests/data/powershell_encoded_command/false_positive.json) | no alert | synthetic |
<!-- evidence:end -->
