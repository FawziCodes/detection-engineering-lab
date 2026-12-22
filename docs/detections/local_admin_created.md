# New local user added to Administrators

An account was created on a host and put in the local Administrators group within an hour.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Windows |
| **Level** | high |
| **ATT&CK** | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account, [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| **Type** | correlation, status `test` |
| **Rule** | [Sigma](../../rules/sigma/windows/local_admin_created.yml) · [KQL](../../rules/sentinel/windows/local_admin_created.kql) · [SPL](../../rules/splunk/windows/local_admin_created.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

A fresh local administrator is a spare key. It works when the domain account that was stolen gets disabled, and it
often escapes review because nobody lists local accounts.

Techniques: [T1136.001 Local Account](https://attack.mitre.org/techniques/T1136/001/) and
[T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/).

## Data source and required logging

Two Security events:

- **4720**, a user was created. Turn on *Account Management > Audit User Account Management*.
- **4732**, a member was added to a local group. Turn on *Account Management > Audit Security Group Management*.

Collect them from workstations as well as servers. On a domain controller these events describe domain accounts.

## Detection logic in plain English

This is a correlation of two base rules, neither of which alerts by itself:

1. A user was created (4720).
2. Someone was added to the group with SID `S-1-5-32-544` (4732). That SID is the built-in Administrators group
   on every Windows machine, in every language.

The alert needs both within an hour, in that order, for the same account. The two events store the account's SID
under different names (`TargetSid` and `MemberSid`), so the rule joins those two fields.

**Blind spot:** adding an existing account to Administrators, such as Guest, does not alert here. Neither does
waiting more than an hour.

## False positives and tuning

Workstation build scripts and help desk setups. Exclude the build account during the build window. If you use
LAPS with a custom admin account, allow that one account name.

## Triage steps

1. Look at the new account's name. Does it follow your naming scheme, or does it imitate a system account?
2. Check who created it and who promoted it. The same account within seconds suggests a script.
3. Look for a ticket or a device build at that time.
4. Follow the creator's logon session back to its source.
5. Check whether the new account has signed in yet, and from where.
6. Search for the same new account name on other hosts.
7. Escalate if nobody can explain it within the hour.

## Response actions

- Disable the new account. Keep it until the investigation is over.
- Investigate the account that created it, since that one is already compromised or misused.
- Isolate the host if the creation came from an unknown session.
- List the local administrators on similar hosts and compare.

## Test evidence

The false positives are real. In the first, an attacker's new user went into the Users group only. The true
positive is the same recording with the group changed, so it is labelled synthetic.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [New user, then Administrators 15 seconds later](../../tests/data/local_admin_created/true_positive.json) | alert | synthetic |
| [New user added to Users only](../../tests/data/local_admin_created/false_positive.json) | no alert | real, [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/blob/master/datasets/compound/apt29/day2/apt29_evals_day2_manual.zip) |
| [Existing Guest account added to Administrators, no creation](../../tests/data/local_admin_created/false_positive.json) | no alert | real, [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/Persistence/Network_Service_Guest_added_to_admins_4732.evtx) |
<!-- evidence:end -->
