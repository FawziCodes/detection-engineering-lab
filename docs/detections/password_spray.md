# Password spray against Entra ID

One IP address failed to sign in to ten or more accounts within 30 minutes.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Entra ID |
| **Level** | high |
| **ATT&CK** | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| **Type** | correlation, status `test` |
| **Rule** | [Sigma](../../rules/sigma/entra/password_spray.yml) · [KQL](../../rules/sentinel/entra/password_spray.kql) · [SPL](../../rules/splunk/entra/password_spray.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

Trying many passwords on one account locks it. Trying one common password on every account locks nothing, and in a
company of a few hundred people it often works. That is a password spray.

Technique: [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/).

## Data source and required logging

**Sentinel:** `SigninLogs`, through the Microsoft Entra ID connector (P1 or P2 license).

**Splunk:** `azure:monitor:aad` with `category=SignInLogs`.

Sprays through legacy protocols often land in `AADNonInteractiveUserSignInLogs`. Blocking legacy authentication is
better than watching it.

## Detection logic in plain English

Two results count as a password failure: `50126` (wrong user name or password) and `50053` (refused by smart
lockout, or from an address Microsoft considers malicious). Ten different accounts from one address within 30
minutes raise the alert.

The queries add two things Sigma cannot say. They drop sources with more than five tries per account, since that is
brute force on a few accounts. And they list `CompromisedUsers`, the accounts that signed in successfully from the
same address.

**Blind spot:** attackers with a proxy network use a new address for each try. Catching that takes a tenant-wide
count of failures against the usual baseline.

## False positives and tuning

An office or campus behind one address, on the morning after a password expiry. Your own addresses belong in an
exclusion list, but keep a second, higher threshold for them instead of ignoring them.

A misconfigured service that replays old passwords for many users looks the same. It repeats at regular intervals
and never stops.

## Triage steps

1. Check `CompromisedUsers` first. Any name there is an incident, not an alert.
2. Look up the IP address. A hosting provider or anonymizer supports a spray, and your own office does not.
3. Look at the account names. An alphabetical list, or names of former staff, suggests a harvested directory.
4. Check the app and user agent. Old clients and scripts are typical.
5. Search for the same user agent from other addresses in the same hours.
6. Check whether any targeted account had an MFA prompt afterwards. That means its password was guessed.
7. Escalate if any account succeeded, or if privileged accounts were targeted.

## Response actions

- Reset the password and revoke the sessions of every account that succeeded.
- Block the source address, and its provider if you have no business with it.
- Block legacy authentication if any of the attempts used it.
- Turn on banned password lists, so the common guesses stop working.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Twelve accounts, one guess each, one IP](../../tests/data/password_spray/true_positive.json) | alert | synthetic |
| [One user mistypes the password twelve times](../../tests/data/password_spray/false_positive.json) | no alert | synthetic |
| [Four people behind the office IP mistype on Monday morning](../../tests/data/password_spray/false_positive.json) | no alert | synthetic |
<!-- evidence:end -->
