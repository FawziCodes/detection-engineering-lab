# PowerShell download cradle

One PowerShell command line both downloads something and runs it.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | high |
| **ATT&CK** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell (was T1086), [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/powershell_download_cradle.yml) · [KQL](../../rules/sentinel/windows/powershell_download_cradle.kql) · [SPL](../../rules/splunk/windows/powershell_download_cradle.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

A download cradle fetches code and runs it straight from memory. Nothing has to touch the disk, so file scanning
never gets a look. It is the usual bridge between a phishing document and the real malware.

Techniques: [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) and
[T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/).

## Data source and required logging

**Splunk:** Sysmon event 1, collected with the Splunk Add-on for Sysmon (`XmlWinEventLog`).

**Sentinel:** either source is enough, and the query reads both.

- Security event 4688 through the Windows Security Events connector. Turn on *Audit Process Creation*, and
  the policy *Include command line in process creation events*. Without the second one `CommandLine` is empty
  and this rule sees nothing.
- `DeviceProcessEvents` from Defender for Endpoint, which has the command line by default.

## Detection logic in plain English

Three things have to be true together:

1. The process is PowerShell, by path or by original file name.
2. The command line downloads: `Net.WebClient`, `DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `iwr`,
   `Invoke-RestMethod`, `irm` or `Start-BitsTransfer`.
3. The same command line runs something: `Invoke-Expression`, `IEX`, `.Invoke(` or `Start-Process`.

Downloading alone is ordinary admin work, which is why the third condition exists.

**Blind spots:** a cradle inside `-EncodedCommand` is unreadable here, and
[powershell_encoded_command](powershell_encoded_command.md) catches that one. Downloads through `certutil`,
`curl.exe` or COM objects are not covered. A cradle typed into an open session only appears in script block
logging (4104).

## False positives and tuning

The best-known one-line installers are real cradles. Chocolatey, Scoop and others tell people to paste
`iex ((New-Object System.Net.WebClient).DownloadString(...))`. Allow them by exact URL and only for the people
who install software.

Do not allow a whole domain such as `raw.githubusercontent.com`. Attackers host payloads there too.

## Triage steps

1. Read the `Url` column. Is it an internal server, a known installer, or an address nobody recognizes?
2. Look the domain or IP address up in threat intelligence. Do not open it from your own machine.
3. Check the parent process. A document reader, a browser or `wscript.exe` suggests phishing.
4. Confirm in proxy or DNS logs whether the download succeeded and how large the answer was.
5. Look for what followed on the host in the next ten minutes: child processes, new connections, scheduled tasks.
6. Search for the same URL on every other host.
7. Escalate if the download succeeded and the URL is not a known installer.

## Response actions

- Isolate the host if the payload ran.
- Block the URL and its domain at the proxy and in DNS.
- Get a copy of the payload through your sandbox, so you can search for its hash.
- If it came by e-mail, pull the message from every mailbox that received it.

## Test evidence

The OTRF recordings contain no readable cradle, so the true positive comes from EVTX-ATTACK-SAMPLES.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [DownloadFile followed by IEX](../../tests/data/powershell_download_cradle/true_positive.json) | alert | real, [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/AutomatedTestingTools/panache_sysmon_vs_EDRTestingScript.evtx) |
| [Download with nothing executed](../../tests/data/powershell_download_cradle/false_positive.json) | no alert | real, [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/AutomatedTestingTools/panache_sysmon_vs_EDRTestingScript.evtx) |
| [Starts a local program, downloads nothing](../../tests/data/powershell_download_cradle/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip) |
<!-- evidence:end -->
