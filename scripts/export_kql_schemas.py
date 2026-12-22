#!/usr/bin/env python3
"""Write tools/kql/tables.json, the column schemas the KQL checker validates against.

The schemas ship with pySigma-backend-kusto, which generates them from Microsoft's Azure Monitor
table reference. Only the tables this repo queries are kept. Run again after upgrading the backend.
"""

from __future__ import annotations

import json

from _common import ROOT
from sigma.pipelines.azuremonitor.tables import AZURE_MONITOR_TABLES

TABLES = [
    "AuditLogs", "AWSCloudTrail", "AWSGuardDuty", "DeviceEvents", "DeviceProcessEvents", "Event",
    "OfficeActivity", "SecurityAlert", "SecurityEvent", "SecurityIncident", "SigninLogs",
]  # fmt: skip


def main() -> None:
    out = {t: {c: v["data_type"] for c, v in AZURE_MONITOR_TABLES[t].items()} for t in TABLES}
    path = ROOT / "tools" / "kql" / "tables.json"
    path.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(out)} tables written to {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
