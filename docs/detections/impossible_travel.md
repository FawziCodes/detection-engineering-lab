# Impossible-travel sign-in

One account signed in successfully from two places that are too far apart for the time between them.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | Entra ID |
| **Level** | medium |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Cloud Accounts |
| **Type** | correlation, status `experimental` |
| **Rule** | [Sigma](../../rules/sigma/entra/impossible_travel.yml) · [KQL](../../rules/sentinel/entra/impossible_travel.kql) · [SPL](../../rules/splunk/entra/impossible_travel.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

A valid password, or a stolen session token, lets an attacker in without breaking anything. What gives them
away is where they are. [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) is the entry
point of most Microsoft 365 compromises, and geography is one of the few signals that needs nothing except the
sign-in log.

## Data source and required logging

**Sentinel:** `SigninLogs`, through the Microsoft Entra ID connector. Exporting sign-in logs needs an Entra ID
P1 or P2 license.

**Splunk:** the same log through an Event Hub, as `azure:monitor:aad` with `category=SignInLogs`.

`AADNonInteractiveUserSignInLogs` is a separate table and is not read here. Token replay often shows up only
there, so it is the first thing to add if you have the volume budget.

## Detection logic in plain English

**Sigma cannot express this.** It has no way to compute a distance or a speed. The Sigma file holds an
approximation that is still useful by itself: successful sign-ins from two countries within one hour. It
misses fast travel inside a large country, and it is marked `experimental` for that reason.

The KQL and SPL versions do the real calculation:

1. Take successful sign-ins with coordinates, ordered by user and time.
2. Compare each one with the same user's previous sign-in, if the IP address changed.
3. Compute the great-circle distance and divide it by the time between them.
4. Alert above 500 km and 900 km/h. The first limit ignores geolocation jitter. The second is roughly the
   cruise speed of an airliner.

## False positives and tuning

VPNs are the biggest source: the user is in Beirut and the exit is in Frankfurt. Put your own exits in
`trustedIPs`. Mobile carriers, cloud proxies and wrong geolocation (mostly IPv6) cause the rest.

If it is still noisy, keep only the cases where the user agent changed too, or where the second sign-in
came from a network the user has never used. Raising the speed limit does not help, since false hits usually
show absurd speeds as well.

## Triage steps

1. Check both IP addresses. Is either one a known VPN, proxy, mobile carrier or hosting provider?
2. Compare `UserAgent` with `PrevUserAgent`. The same browser build on both suggests a VPN. A script client such as `python-requests` suggests an attacker.
3. Look at the user's last 30 days. Have they used this country or network before?
4. Check whether MFA was satisfied, and how. A claim carried in the token, with no new prompt, can mean a stolen session.
5. Review what the account did after the second sign-in: inbox rules, mail access, new MFA methods, app consents.
6. Ask the user, by phone or in person. Do not use the mailbox that may be compromised.
7. Escalate if the user did not make both sign-ins, or if you cannot reach them and step 5 shows anything.

## Response actions

- Revoke all sessions and refresh tokens, then reset the password. A reset alone leaves stolen tokens working for a while.
- Remove MFA methods and app consents that were added after the suspicious sign-in.
- Block the attacker's IP address with a Conditional Access named location.
- Check the mailbox for forwarding rules with [inbox_forwarding_rule](inbox_forwarding_rule.md).

## Test evidence

The Sigma correlation is tested on the events below. The speed calculation is checked separately in
`tests/test_geo_velocity.py`, which reads the two limits out of both queries, applies the same formula to the
sample coordinates and confirms that only the attack exceeds them.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Beirut, then Sao Paulo 25 minutes later](../../tests/data/impossible_travel/true_positive.json) | alert | synthetic |
| [Beirut, then Paris after a normal flight](../../tests/data/impossible_travel/false_positive.json) | no alert | synthetic |
| [Second country failed to sign in](../../tests/data/impossible_travel/false_positive.json) | no alert | synthetic |
<!-- evidence:end -->
