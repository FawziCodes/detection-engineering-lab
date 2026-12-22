# MFA fatigue

One user failed the MFA step five or more times within ten minutes.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Entra ID |
| **Level** | high |
| **ATT&CK** | [T1621](https://attack.mitre.org/techniques/T1621/) Multi-Factor Authentication Request Generation |
| **Type** | correlation, status `test` |
| **Rule** | [Sigma](../../rules/sigma/entra/mfa_fatigue.yml) · [KQL](../../rules/sentinel/entra/mfa_fatigue.kql) · [SPL](../../rules/splunk/entra/mfa_fatigue.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

When an attacker has the password but not the phone, they can keep asking. Prompt after prompt arrives, often at
night, until the user taps *Approve* to make it stop. Uber was breached this way in 2022.

Technique: [T1621 MFA Request Generation](https://attack.mitre.org/techniques/T1621/).

## Data source and required logging

**Sentinel:** `SigninLogs`, through the Microsoft Entra ID connector (P1 or P2 license).

**Splunk:** `azure:monitor:aad` with `category=SignInLogs`.

The reason a prompt failed is in `Status.additionalDetails`, for example *MFA denied; user declined the
authentication*.

## Detection logic in plain English

Error `500121` means the password was accepted and the MFA step failed. Five of those for one user inside any
ten-minute window raise the alert.

The queries use a sliding window, so a burst that crosses a clock boundary still counts as one. They then add the
column that matters most: `ApprovedAfterBurst`, true when a sign-in from one of the same IP addresses succeeded
within 30 minutes of the burst.

**Blind spot:** a patient attacker who sends one prompt an hour stays below the threshold.

## False positives and tuning

A user with a new phone or a broken authenticator app who keeps retrying. An app with an expired session can do
the same without the user noticing. In both cases the IP address is the user's own.

If your volume is high, count only the prompts the user *declined*. Number matching in Microsoft Authenticator
makes this attack much harder, and with it on, a burst is more likely to be a real user in trouble.

## Triage steps

1. Look at `ApprovedAfterBurst`. If it is true, treat the account as compromised and go to the response now.
2. Compare the IP address and country with the user's normal sign-ins.
3. Read `Reasons`. *User declined* means the user noticed something was wrong.
4. Call the user. Did they start these sign-ins?
5. If they did not, the password is known to someone else. Look for how: a spray, phishing, or a leak.
6. Check whether other users have failures from the same IP address.
7. Escalate if the user did not start them, approved or not.

## Response actions

- Reset the password. The attacker has it, whether or not a prompt was approved.
- If a prompt was approved, revoke all sessions and review MFA methods, inbox rules and app consents.
- Block the source IP address in Conditional Access.
- Turn on number matching, and give users a way to report unexpected prompts.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Six prompts declined in under six minutes, then one approved](../../tests/data/mfa_fatigue/true_positive.json) | alert | synthetic |
| [Two missed prompts, then success](../../tests/data/mfa_fatigue/false_positive.json) | no alert | synthetic |
| [Five failures spread over a working day](../../tests/data/mfa_fatigue/false_positive.json) | no alert | synthetic |
<!-- evidence:end -->
