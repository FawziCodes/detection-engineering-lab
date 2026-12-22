# detection-engineering-lab

[![CI](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml)

Detections written, tested and shipped as code: one Sigma rule in, Sentinel KQL and Splunk SPL out.

Work in progress. Rules land phase by phase, and each one has to pass CI first.

## ATT&CK coverage

<!-- coverage:start -->
_No rules yet._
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
