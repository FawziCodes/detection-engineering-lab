# Inbox rule or mailbox setting forwards mail externally

A mailbox started forwarding its mail to an address outside the organization.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Microsoft 365 |
| **Level** | medium |
| **ATT&CK** | [T1114.003](https://attack.mitre.org/techniques/T1114/003/) Email Forwarding Rule |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/m365/inbox_forwarding_rule.yml) · [KQL](../../rules/sentinel/m365/inbox_forwarding_rule.kql) · [SPL](../../rules/splunk/m365/inbox_forwarding_rule.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

After taking over a mailbox, the attacker wants to keep reading it after the password is reset. A forwarding rule
does that quietly. In invoice fraud it is the central tool: the attacker watches for a payment, then steps into the
conversation.

Technique: [T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/).

## Data source and required logging

The Microsoft 365 unified audit log, Exchange workload.

- **Sentinel:** the Microsoft 365 connector with Exchange selected, table `OfficeActivity`.
- **Splunk:** the Splunk Add-on for Microsoft Office 365, sourcetype `o365:management:activity`.

Auditing is on by default in most tenants. `Get-AdminAuditLogConfig` confirms it.

## Detection logic in plain English

Either of two acts:

- An inbox rule was made or changed (`New-InboxRule`, `Set-InboxRule`) with `ForwardTo`, `ForwardAsAttachmentTo`
  or `RedirectTo`.
- A forwarding address was set on the whole mailbox (`Set-Mailbox` with `ForwardingSmtpAddress`). When someone
  removes forwarding, the same parameter is logged with an empty value. That does not match.

**Sigma does not know your domains**, so the Sigma rule fires on internal forwarding as well. The KQL and SPL
versions take the addresses apart and keep only those outside `internalDomains`. Set that list before you turn
the rule on.

**Blind spot:** rules made in the Outlook desktop client are logged as `UpdateInboxRules`, in a different format,
and are not covered. Neither are tenant-wide transport rules.

## False positives and tuning

People who forward to a private mailbox. That may be harmless, and it is often against policy, so it deserves a
conversation and not an exclusion.

Ticketing systems that receive mail by forwarding can be allowed by exact recipient address.

## Triage steps

1. Look at the recipient. A free mail address or a domain that resembles a partner's is suspicious.
2. Read the conditions. Words such as *invoice*, *payment* or *bank* point to fraud. So does deleting or marking mail as read.
3. Check the rule's name. Attackers like a single dot or a space.
4. Compare the client IP address with the user's normal sign-ins.
5. Look for suspicious sign-ins to the account in the days before.
6. Ask the user by phone. Do not send them mail about it.
7. Escalate if the user did not make the rule.

## Response actions

- Remove the rule, and check for others, including hidden ones, with `Get-InboxRule -IncludeHidden`.
- Reset the password, revoke sessions and review MFA methods.
- Find out what was forwarded, and tell the people whose data it was.
- If payments were discussed, warn finance and the other party right away.
- Block automatic external forwarding in the outbound spam policy.

## Test evidence

All four samples are real audit records from recorded mailbox attacks, with names and addresses replaced.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Attacker rule forwards invoice mail to an outside address](../../tests/data/inbox_forwarding_rule/true_positive.json) | alert | real, [Invictus IR o365_dataset](https://github.com/invictus-ir/o365_dataset) |
| [Mailbox-wide forwarding to an outside address](../../tests/data/inbox_forwarding_rule/true_positive.json) | alert | real, [Invictus IR o365_dataset](https://github.com/invictus-ir/o365_dataset) |
| [Forwarding address removed from the mailbox](../../tests/data/inbox_forwarding_rule/false_positive.json) | no alert | real, [Invictus IR o365_dataset](https://github.com/invictus-ir/o365_dataset) |
| [Inbox rule that does not forward](../../tests/data/inbox_forwarding_rule/false_positive.json) | no alert | real, [Invictus IR o365_dataset](https://github.com/invictus-ir/o365_dataset) |
<!-- evidence:end -->
