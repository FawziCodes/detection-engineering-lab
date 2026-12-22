#!/usr/bin/env python3
"""Generate the Sentinel workbook and the Splunk app from the rules, so a new rule shows up in both.

build_dashboards.py            write everything under dashboards/
build_dashboards.py --check    fail if anything there is out of date (CI)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from _common import ROOT, Rule, load_attack, load_rules
from check_spl import strip_comments

OUT = ROOT / "dashboards"
WORKBOOK = OUT / "sentinel" / "detection-overview.workbook.json"
STUDIO = OUT / "splunk" / "detection-overview.json"
APP = OUT / "splunk" / "app" / "detection_engineering_lab"
REPO = "https://github.com/FawziCodes/detection-engineering-lab"

# Every remediation Lambda in aws-lab/ runs as a role named <project>-<playbook>, and these are the only
# services it changes. Without the service filter, Lambda's own log writes would count as fixes.
LAB_ROLE = "adr-lab-"
FIXED_SERVICES = ("s3.amazonaws.com", "iam.amazonaws.com", "cloudtrail.amazonaws.com")

# Replayed test events are JSON whatever their sourcetype. The app says so for this host only, so real
# Windows events in XML are left alone.
REPLAY_HOST = "detection-lab-replay"

# ---------------------------------------------------------------- Sentinel

ALERTS = """SecurityAlert
| where AlertName in ({Rule})
| summarize arg_max(TimeGenerated, *) by SystemAlertId"""


def entity_query(kind: str, value: str) -> str:
    return f"""{ALERTS}
| mv-expand Entity = todynamic(Entities)
| where tostring(Entity.Type) =~ "{kind}"
| extend Value = {value}
| where isnotempty(Value)
| summarize Alerts = dcount(SystemAlertId), Rules = dcount(AlertName), LastSeen = max(TimeGenerated) by Value
| top 10 by Alerts desc"""


SENTINEL_QUERIES = {
    "tiles": f"""let alerts = materialize({ALERTS});
let incidents = SecurityIncident
    | summarize arg_max(TimeGenerated, *) by IncidentNumber
    | where Title in ({{Rule}});
union
    (alerts | summarize Value = count() | extend Order = 1, Name = "Alerts"),
    (alerts | summarize Value = dcount(AlertName) | extend Order = 2, Name = "Rules that fired"),
    (alerts | summarize Value = countif(AlertSeverity == "High") | extend Order = 3, Name = "High severity"),
    (incidents | summarize Value = countif(Status != "Closed") | extend Order = 4, Name = "Open incidents")
| sort by Order asc
| project Name, Value""",
    "timeline": f"""{ALERTS}
| summarize Alerts = count() by AlertSeverity, bin(TimeGenerated, {{TimeRange:grain}})""",
    "top_rules": f"""{ALERTS}
| summarize Alerts = count(), LastSeen = max(TimeGenerated) by Rule = AlertName, Severity = AlertSeverity
| top 10 by Alerts desc""",
    "tactics": f"""{ALERTS}
| mv-expand Tactic = split(Tactics, ",") to typeof(string)
| extend Tactic = trim(" ", Tactic)
| where isnotempty(Tactic)
| summarize Alerts = count() by Tactic
| sort by Alerts desc""",
    "accounts": entity_query(
        "account",
        'case(isnotempty(Entity.UPNSuffix), strcat(Entity.Name, "@", Entity.UPNSuffix), '
        'isnotempty(Entity.NTDomain), strcat(Entity.NTDomain, "\\\\", Entity.Name), tostring(Entity.Name))',
    ),
    "hosts": entity_query("host", "tostring(Entity.HostName)"),
    "ips": entity_query("ip", "tostring(Entity.Address)"),
    "remediation": f"""AWSCloudTrail
| where EventSource in ({", ".join(f'"{s}"' for s in FIXED_SERVICES)})
| where ReadOnly == false and UserIdentityArn contains ":assumed-role/{LAB_ROLE}"
| extend Playbook = extract(@"assumed-role/([^/]+)", 1, UserIdentityArn)
| extend Request = parse_json(RequestParameters)
| extend Target = coalesce(tostring(Request.bucketName), tostring(Request.userName), tostring(Request.name))
| extend Outcome = iff(isempty(ErrorCode), "Success", ErrorCode)
| project TimeGenerated, Playbook, Action = EventName, Target, Outcome, AWSRegion
| sort by TimeGenerated desc""",
    "sources": """union isfuzzy=true withsource=Table
    SecurityEvent, Event, DeviceProcessEvents, DeviceEvents, SigninLogs, OfficeActivity, AWSCloudTrail
| summarize Events = count(), LastEvent = max(TimeGenerated) by Table
| sort by Events desc""",
}


def workbook(rules: list[Rule]) -> dict:
    titles = [r.primary["title"] for r in rules]

    def query(name: str, title: str, visualization: str, width: int = 100, **settings) -> dict:
        content = {
            "version": "KqlItem/1.0",
            "query": SENTINEL_QUERIES[name],
            "size": settings.pop("size", 0),
            "title": title,
            "timeContextFromParameter": "TimeRange",
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
            "visualization": visualization,
            **settings,
        }
        item = {"type": 3, "content": content, "name": name}
        if width != 100:
            item["customWidth"] = str(width)
        return item

    def text(name: str, markdown: str) -> dict:
        return {"type": 1, "content": {"json": markdown}, "name": name}

    def bars(column: str = "Alerts", **more) -> dict:
        formatters = [{"columnMatch": column, "formatter": 4, "formatOptions": {"palette": "blue"}}]
        return {"gridSettings": {"formatters": formatters, **more}}

    hour, day = 3_600_000, 86_400_000
    spans = [hour, 4 * hour, 12 * hour, day, 3 * day, 7 * day, 14 * day, 30 * day, 90 * day]
    parameters = {
        "type": 9,
        "name": "parameters",
        "content": {
            "version": "KqlParameterItem/1.0",
            "parameters": [
                {
                    "id": str(uuid5(NAMESPACE_URL, f"{REPO}#TimeRange")),
                    "version": "KqlParameterItem/1.0",
                    "name": "TimeRange",
                    "label": "Time range",
                    "type": 4,
                    "isRequired": True,
                    "value": {"durationMs": 7 * day},
                    "typeSettings": {
                        "selectableValues": [{"durationMs": s} for s in spans],
                        "allowCustom": True,
                    },
                },
                {
                    "id": str(uuid5(NAMESPACE_URL, f"{REPO}#Rule")),
                    "version": "KqlParameterItem/1.0",
                    "name": "Rule",
                    "type": 2,
                    "isRequired": True,
                    "multiSelect": True,
                    "quote": "'",
                    "delimiter": ",",
                    "typeSettings": {
                        "additionalResourceOptions": ["value::all"],
                        "selectAllValue": "",
                        "showDefault": False,
                    },
                    "jsonData": json.dumps([{"value": t, "label": t} for t in titles]),
                    "value": ["value::all"],
                },
            ],
            "style": "pills",
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
        },
    }
    colors = {"High": "redBright", "Medium": "orange", "Low": "yellow", "Informational": "gray"}
    items = [
        text(
            "title",
            "## Detection overview\nAlerts raised by the rules in "
            f"[detection-engineering-lab]({REPO}). Name each analytics rule after its Sigma rule.",
        ),
        parameters,
        query(
            "tiles",
            "",
            "tiles",
            size=4,
            tileSettings={
                "titleContent": {"columnMatch": "Name", "formatter": 1},
                "leftContent": {
                    "columnMatch": "Value",
                    "formatter": 12,
                    "formatOptions": {},
                },
                "showBorder": True,
            },
        ),
        query(
            "timeline",
            "Alerts over time by severity",
            "barchart",
            chartSettings={"seriesLabelSettings": [{"seriesName": s, "color": c} for s, c in colors.items()]},
        ),
        query("top_rules", "Top 10 triggered rules", "table", 50, **bars()),
        query("tactics", "Alerts by ATT&CK tactic", "table", 50, **bars()),
        query("accounts", "Top affected accounts", "table", 33, **bars()),
        query("hosts", "Top affected hosts", "table", 33, **bars()),
        query("ips", "Top source IPs", "table", 33, **bars()),
        query(
            "remediation",
            "AWS remediation events",
            "table",
            noDataMessage="No fixes in this period. This panel fills when aws-lab/ is deployed and its "
            "CloudTrail is connected.",
        ),
        query(
            "sources",
            "Log sources behind the rules",
            "table",
            noDataMessage="None of the tables these rules read has data in this period.",
        ),
        text(
            "sources-note",
            "A rule that never fires may just have no data. If a table is missing above, connect it first.",
        ),
    ]
    return {
        "version": "Notebook/1.0",
        "items": items,
        "fallbackResourceIds": [],
        "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json",
    }


# ------------------------------------------------------------------ Splunk

# Searches that aggregate lose _time. Each one says which of its columns dates the alert.
ALERT_TIME = {
    "local_admin_created": "added_time",
    "lsass_memory_access": "last_seen",
    "mfa_fatigue": "burst_start",
    "password_spray": "first_seen",
}
SPLUNK_SEVERITY = {"informational": 2, "low": 2, "medium": 3, "high": 4, "critical": 5}
LEVEL_COLORS = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#338ced"}


def oneline(query: str) -> str:
    return re.sub(r"\s*\n\s*", " ", query.strip())


def day_long(rule: Rule) -> bool:
    """The KQL version already says how far back each rule has to look."""
    return bool(re.search(r"^let lookback = 1d;", rule.kql.read_text(encoding="utf-8"), re.M))


def saved_search(rule: Rule, minute: int, tactic_names: dict[str, str]) -> str:
    sigma = rule.primary
    lines = [ln.strip() for ln in strip_comments(rule.spl.read_text(encoding="utf-8")).splitlines()]
    lines = [ln for ln in lines if ln]
    if rule.slug in ALERT_TIME:
        lines.append(f'| eval _time=strptime({ALERT_TIME[rule.slug]}, "%m/%d/%Y %H:%M:%S")')
    level = sigma["level"]
    settings = {
        "description": oneline(sigma["description"]),
        "search": " \\\n".join(lines),
        "enableSched": 1,
        "cron_schedule": f"{minute} * * * *",
        "realtime_schedule": 0,
        "dispatch.earliest_time": "-1445m@m" if day_long(rule) else "-65m@m",
        "dispatch.latest_time": "-5m@m",
        "counttype": "number of events",
        "relation": "greater than",
        "quantity": 0,
        "alert.track": 1,
        "alert.severity": SPLUNK_SEVERITY[level],
        "action.summary_index": 1,
        "action.summary_index._name": "detections",
        "action.summary_index.level": level,
        "action.summary_index.tactic": ";".join(tactic_names[t] for t in rule.tactics),
        "action.summary_index.technique": ";".join(rule.techniques),
        "action.summary_index.sigma_id": sigma["id"],
    }
    return "\n".join([f"[{sigma['title']}]", *(f"{k} = {v}" for k, v in settings.items())])


# The day-long searches run every hour, so the same alert comes back until it ages out. Count it once.
KEY_FIELDS = "user dest src_ip signature eventID process_id task_name service_name bucket".split()
MACRO = " ".join(
    [
        "index=detections",
        '| eval alert_key=search_name."|"._time'
        + "".join(f'."|".coalesce(mvjoin({f}, ","), "")' for f in KEY_FIELDS),
        "| dedup alert_key",
    ]
)


def split_values(field: str) -> str:
    """One alert can name several users or addresses. The index keeps them on separate lines."""
    return (
        f'| makemv tokenizer="([^\\n]+)" {field} | mvexpand {field} | where {field}!=""'
        f" | stats count AS alerts dc(search_name) AS rules BY {field} | sort 10 - alerts"
    )


SPLUNK_CHAINS = {
    "total": "| stats count",
    "fired": "| stats dc(search_name) AS rules",
    "high": '| where level="high" OR level="critical" | stats count',
    "timeline": "| timechart count BY level",
    "top_rules": "| stats count AS alerts BY search_name | sort 10 - alerts | rename search_name AS rule",
    "tactics": '| makemv delim=";" tactic | mvexpand tactic | stats count AS alerts BY tactic | sort -alerts',
    "users": split_values("user"),
    "hosts": split_values("dest"),
    "ips": split_values("src_ip"),
    "latest": "| sort 20 - _time | rename search_name AS rule | table _time rule level user dest src_ip",
}
SPLUNK_BASE = oneline("""
`detections`
| search search_name="$rule$"
| fields _time search_name level tactic user dest src_ip""")
SPLUNK_REMEDIATION = oneline(f"""
index=aws sourcetype=aws:cloudtrail readOnly="false" userIdentity.arn="*:assumed-role/{LAB_ROLE}*"
    eventSource IN ({", ".join(f'"{s}"' for s in FIXED_SERVICES)})
| rex field=userIdentity.arn "assumed-role/(?<playbook>[^/]+)"
| eval target=coalesce('requestParameters.bucketName', 'requestParameters.userName', 'requestParameters.name')
| eval outcome=coalesce(errorCode, "Success")
| rename eventName AS action, awsRegion AS region
| table _time playbook action target outcome region
| sort - _time""")


def studio(rules: list[Rule]) -> dict:
    period = {"earliest": "$global_time.earliest$", "latest": "$global_time.latest$"}
    sources = {
        "ds_base": {
            "type": "ds.search",
            "name": "Alerts",
            "options": {"query": SPLUNK_BASE, "queryParameters": period},
        },
        "ds_remediation": {
            "type": "ds.search",
            "name": "AWS remediation events",
            "options": {"query": SPLUNK_REMEDIATION, "queryParameters": period},
        },
    }
    for name, query in SPLUNK_CHAINS.items():
        sources[f"ds_{name}"] = {
            "type": "ds.chain",
            "name": name.replace("_", " ").capitalize(),
            "options": {"extend": "ds_base", "query": query},
        }

    def viz(kind: str, source: str, title: str, **options) -> dict:
        return {
            "type": f"splunk.{kind}",
            "title": title,
            "dataSources": {"primary": f"ds_{source}"},
            "options": options,
        }

    bar = {"legendDisplay": "off", "seriesColors": ["#338ced"], "xAxisTitleVisibility": "hide"}
    panels = {
        "viz_total": viz("singlevalue", "total", "Alerts"),
        "viz_fired": viz("singlevalue", "fired", "Rules that fired"),
        "viz_high": viz("singlevalue", "high", "High severity"),
        "viz_timeline": viz(
            "column",
            "timeline",
            "Alerts over time by severity",
            stackMode="stacked",
            seriesColorsByField=LEVEL_COLORS,
            legendDisplay="top",
            xAxisTitleVisibility="hide",
            yAxisTitleText="Alerts",
        ),
        "viz_top_rules": viz("bar", "top_rules", "Top 10 triggered rules", **bar),
        "viz_tactics": viz("bar", "tactics", "Alerts by ATT&CK tactic", **bar),
        "viz_users": viz("table", "users", "Top affected accounts", count=10),
        "viz_hosts": viz("table", "hosts", "Top affected hosts", count=10),
        "viz_ips": viz("table", "ips", "Top source IPs", count=10),
        "viz_remediation": viz("table", "remediation", "AWS remediation events", count=10),
        "viz_latest": viz("table", "latest", "Latest alerts", count=20),
    }
    # x, y, width, height on a 1200-wide grid
    grid = {
        "viz_total": (0, 0, 400, 120),
        "viz_fired": (400, 0, 400, 120),
        "viz_high": (800, 0, 400, 120),
        "viz_timeline": (0, 120, 1200, 280),
        "viz_top_rules": (0, 400, 700, 360),
        "viz_tactics": (700, 400, 500, 360),
        "viz_users": (0, 760, 400, 320),
        "viz_hosts": (400, 760, 400, 320),
        "viz_ips": (800, 760, 400, 320),
        "viz_remediation": (0, 1080, 1200, 300),
        "viz_latest": (0, 1380, 1200, 420),
    }
    choices = [{"label": r.primary["title"], "value": r.primary["title"]} for r in rules]
    return {
        "title": "Detection overview",
        "description": "Alerts raised by the rules in detection-engineering-lab",
        "visualizations": panels,
        "dataSources": sources,
        "defaults": {},
        "inputs": {
            "input_time": {
                "type": "input.timerange",
                "title": "Time range",
                "options": {"token": "global_time", "defaultValue": "-7d@h,now"},
            },
            "input_rule": {
                "type": "input.dropdown",
                "title": "Rule",
                "options": {
                    "token": "rule",
                    "defaultValue": "*",
                    "items": [
                        {"label": "All rules", "value": "*"},
                        *choices,
                    ],
                },
            },
        },
        "layout": {
            "type": "grid",
            "options": {"width": 1200, "height": 1800},
            "globalInputs": ["input_time", "input_rule"],
            "structure": [
                {"item": item, "type": "block", "position": dict(zip("xywh", box, strict=True))}
                for item, box in grid.items()
            ],
        },
    }


GENERATED = "# Generated by scripts/build_dashboards.py. Edit the rules or that script, not this file.\n"


def conf(*stanzas: tuple[str, dict]) -> str:
    blocks = ["\n".join([f"[{name}]", *(f"{k} = {v}" for k, v in body.items())]) for name, body in stanzas]
    return GENERATED + "\n" + "\n\n".join(blocks) + "\n"


def splunk_app(rules: list[Rule], dashboard: str) -> dict[Path, str]:
    tactic_names = {key: t["name"] for key, t in load_attack()["tactics"].items()}
    searches = [saved_search(r, 5 + i, tactic_names) for i, r in enumerate(rules)]
    view = (
        '<dashboard version="2" theme="dark">\n'
        "  <label>Detection overview</label>\n"
        "  <description>Alerts raised by the rules in detection-engineering-lab</description>\n"
        f"  <definition><![CDATA[\n{dashboard}  ]]></definition>\n"
        "</dashboard>\n"
    )
    nav = (
        '<nav search_view="search">\n'
        '  <view name="detection_overview" default="true" />\n'
        '  <view name="search" />\n'
        '  <view name="alerts" />\n'
        "</nav>\n"
    )
    default = APP / "default"
    return {
        default / "app.conf": conf(
            ("install", {"is_configured": 0}),
            ("ui", {"is_visible": 1, "label": "Detection Engineering Lab"}),
            (
                "launcher",
                {
                    "author": "Fawzi Rabah",
                    "description": "Scheduled detections and one dashboard over their alerts",
                    "version": "1.0.0",
                },
            ),
            ("package", {"id": APP.name, "check_for_updates": 0}),
            ("id", {"name": APP.name, "version": "1.0.0"}),
        ),
        default / "indexes.conf": conf(
            (
                "detections",
                {
                    "homePath": "$SPLUNK_DB/detections/db",
                    "coldPath": "$SPLUNK_DB/detections/colddb",
                    "thawedPath": "$SPLUNK_DB/detections/thaweddb",
                },
            )
        ),
        default / "macros.conf": conf(("detections", {"definition": MACRO})),
        default / "props.conf": conf((f"host::{REPLAY_HOST}", {"KV_MODE": "json"})),
        default / "savedsearches.conf": GENERATED + "\n" + "\n\n".join(searches) + "\n",
        default / "data" / "ui" / "nav" / "default.xml": nav,
        default / "data" / "ui" / "views" / "detection_overview.xml": view,
        APP / "metadata" / "default.meta": "[]\naccess = read : [ * ], write : [ admin, sc_admin ]\n\n"
        "[savedsearches]\nexport = none\n\n[macros]\nexport = none\n",
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true", help="compare only, write nothing")
    args = parser.parse_args()

    rules = load_rules()
    dashboard = json.dumps(studio(rules), indent=2, ensure_ascii=False) + "\n"
    files = {
        WORKBOOK: json.dumps(workbook(rules), indent=2, ensure_ascii=False) + "\n",
        STUDIO: dashboard,
        **splunk_app(rules, dashboard),
    }
    stale = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    if args.check:
        for path in stale:
            print(f"STALE {path.relative_to(ROOT)}: run scripts/build_dashboards.py")
        sys.exit(1 if stale else 0)
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(files[path], encoding="utf-8")
    print(f"{len(files)} dashboard files, {len(stale)} rewritten, {len(rules)} rules")


if __name__ == "__main__":
    main()
