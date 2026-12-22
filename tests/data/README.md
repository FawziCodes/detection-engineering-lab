# Test samples

One folder per rule. `true_positive.json` holds events that must raise an alert, `false_positive.json` events that must
not. Every case says where its events come from:

| `kind` | Meaning |
|---|---|
| `public-dataset` | A real recorded event from a public dataset. `source`, `license` and `changes` are filled in. |
| `vendor-docs` | An example record published by the vendor. |
| `lab` | A real event from this repo's own AWS lab, redacted. |
| `synthetic` | Written by hand. `changes` says why, and what it is based on. |

## Datasets and licenses

| Dataset | License | Used for |
|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | Windows |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | Windows |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) detonation logs | Apache-2.0 | AWS |
| [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) | MIT | AWS |
| [Invictus IR o365_dataset](https://github.com/invictus-ir/o365_dataset) | CC BY 4.0 | Microsoft 365 |
| [AWS CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) | CC BY-SA 4.0 | AWS sign-in examples |

Some source addresses look wrong, such as `075.050.255.67`. The publisher anonymized the Stratus logs, and the replaced
addresses are kept as published.

The events keep the license of the dataset they come from. The repo's own licenses do not cover them.
