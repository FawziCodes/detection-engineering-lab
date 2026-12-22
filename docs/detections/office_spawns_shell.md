# Office application spawning a shell or script host

Word, Excel, Outlook or another Office program started a shell, a script host or a similar tool.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | high |
| **ATT&CK** | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) Spearphishing Attachment (was T1193), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) Malicious File |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/office_spawns_shell.yml) · [KQL](../../rules/sentinel/windows/office_spawns_shell.kql) · [SPL](../../rules/splunk/windows/office_spawns_shell.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

A malicious document cannot do much inside Word. Its macro, exploit or embedded object has to start something
else, and that something is almost always a shell. The parent and child pair is hard for the attacker to avoid and
rare in normal work.

Techniques: [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) and
[T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/).

## Data source and required logging

**Splunk:** Sysmon event 1, collected with the Splunk Add-on for Sysmon (`XmlWinEventLog`).

**Sentinel:** either source is enough, and the query reads both.

- Security event 4688 through the Windows Security Events connector. Turn on *Audit Process Creation*, and
  the policy *Include command line in process creation events*. Without the second one `CommandLine` is empty
  and this rule sees nothing.
- `DeviceProcessEvents` from Defender for Endpoint, which has the command line by default.

## Detection logic in plain English

The parent process is an Office program (Word, Excel, PowerPoint, Outlook, OneNote, Access, Publisher, Visio or the
old equation editor), **and** the child is a shell, a script host or a built-in tool that attackers borrow, such as
`certutil`, `rundll32` or `schtasks`.

**Blind spots:** a macro can start its child through WMI or a scheduled task, which breaks the parent link. The
macro then shows up as `wmiprvse.exe` or `svchost.exe` starting PowerShell, and other rules here cover that part.
Documents opened in the browser never touch these processes.

## False positives and tuning

Finance and reporting teams sometimes have workbooks that call a script. Find the exact workbook and allow that
command line for that group. Better still, get it replaced.

`rundll32.exe` is the noisiest child, because printer dialogs and mail profiles use it. If it floods you, filter
on the DLL it loads.

## Triage steps

1. Read the child's command line. Does it download, decode or launch anything?
2. Read `ParentCommandLine` for the document's name and folder. `Downloads`, `Temp` or an Outlook cache folder suggest an attachment.
3. Find the mail that delivered it: sender, subject, other recipients.
4. Ask the user what they opened, and whether they clicked *Enable Content*.
5. Check what the child process did next.
6. Look for the same document name or hash elsewhere.
7. Escalate if the child downloaded or ran anything, whatever the user remembers.

## Response actions

- Isolate the host.
- Remove the mail from every mailbox, and block the sender and any URL.
- Reset the user's password if anything ran.
- Turn on the attack surface reduction rule that stops Office from creating child processes.

## Test evidence

The public sample is a WINWORD.exe dropped by malware that loads a malicious DLL and then starts `cmd.exe`. No
openly licensed recording of a macro doing the same was found, so that case is synthetic and labelled so.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Trojanized WINWORD.exe starts cmd](../../tests/data/office_spawns_shell/true_positive.json) | alert | real, [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/AutomatedTestingTools/Malware/sideloading_uacbypass_rundll32_injection_c2.evtx) |
| [Macro in a downloaded document starts cmd](../../tests/data/office_spawns_shell/true_positive.json) | alert | synthetic |
| [Excel starts its own App-V helper](../../tests/data/office_spawns_shell/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/covenant_dcom_executeexcel4macro_allowed.zip) |
<!-- evidence:end -->
