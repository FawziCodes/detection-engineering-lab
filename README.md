# detection-engineering-lab

[![CI](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml)

Detections written, tested and shipped as code: one Sigma rule in, Sentinel KQL and Splunk SPL out.

Work in progress. Rules land phase by phase, and each one has to pass CI first.

## ATT&CK coverage

<!-- coverage:start -->
| Tactic | Technique | Detection | Sigma | KQL | SPL | Tested |
|---|---|---|---|---|---|---|
| Initial Access<br>Persistence<br>Privilege Escalation<br>Stealth | T1078.004 Cloud Accounts | [AWS Root Account Usage](docs/detections/root_account_usage.md) | [yml](rules/sigma/aws/root_account_usage.yml) | [kql](rules/sentinel/aws/root_account_usage.kql) | [spl](rules/splunk/aws/root_account_usage.spl) | ✅ |
| Initial Access<br>Persistence<br>Privilege Escalation<br>Stealth | T1078.004 Cloud Accounts | [Impossible Travel Sign-In](docs/detections/impossible_travel.md) | [yml](rules/sigma/entra/impossible_travel.yml) | [kql](rules/sentinel/entra/impossible_travel.kql) | [spl](rules/splunk/entra/impossible_travel.spl) | ✅ |
| Execution<br>Stealth | T1059.001 PowerShell<br>T1027.010 Command Obfuscation | [Encoded or Obfuscated PowerShell Command Line](docs/detections/powershell_encoded_command.md) | [yml](rules/sigma/windows/powershell_encoded_command.yml) | [kql](rules/sentinel/windows/powershell_encoded_command.kql) | [spl](rules/splunk/windows/powershell_encoded_command.spl) | ✅ |
<!-- coverage:end -->

## Quickstart

```bash
make setup                        # Python tools and the KQL checker
make lint convert test coverage   # what you run while working on a rule
make check                        # what CI runs
```

## License

Code is under the [MIT license](LICENSE). Everything in [`rules/`](rules) is under the
[Detection Rule License 1.1](rules/LICENSE.md).
