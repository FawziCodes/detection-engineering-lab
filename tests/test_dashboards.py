"""The dashboards are generated from the rules. These check what Splunk and Sentinel would trip on."""

import configparser
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from _common import load_rules  # noqa: E402
from build_dashboards import ALERT_TIME, APP, KEY_FIELDS, SPLUNK_BASE, STUDIO, WORKBOOK  # noqa: E402
from check_spl import stages, strip_comments  # noqa: E402

RULES = load_rules()
TITLES = [r.primary["title"] for r in RULES]


def read_conf(name: str) -> configparser.ConfigParser:
    """Read a .conf file the way Splunk does: a trailing backslash joins the next line."""
    text = (APP / "default" / name).read_text(encoding="utf-8").replace("\\\n", " ")
    conf = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=("#",))
    conf.optionxform = str
    conf.read_string(text)
    return conf


def last_columns(spl: str) -> list[str]:
    tables = [s for s in stages(strip_comments(spl))[0] if s.startswith("table ")]
    return tables[-1].split()[1:]


SAVED = read_conf("savedsearches.conf")


def test_one_saved_search_per_rule():
    assert SAVED.sections() == TITLES


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_saved_search_is_the_rule(rule):
    """The conf format must not have changed the search on its way in."""
    saved, problems = stages(SAVED[rule.primary["title"]]["search"])
    original, _ = stages(strip_comments(rule.spl.read_text(encoding="utf-8")))
    assert not problems
    if rule.slug in ALERT_TIME:
        assert saved.pop().startswith(f"eval _time=strptime({ALERT_TIME[rule.slug]},")
    assert [s.split() for s in saved] == [s.split() for s in original]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_every_alert_has_a_time_and_an_entity(rule):
    columns = last_columns(rule.spl.read_text(encoding="utf-8"))
    assert ("_time" in columns) != (rule.slug in ALERT_TIME)
    assert ALERT_TIME.get(rule.slug, "_time") in columns
    assert {"user", "dest", "src_ip"} & set(columns), "nothing for the affected-entity panels"


def test_schedules_do_not_collide():
    assert len({SAVED[t]["cron_schedule"] for t in TITLES}) == len(TITLES)


def test_key_fields_exist_in_some_rule():
    seen = {c for r in RULES for c in last_columns(r.spl.read_text(encoding="utf-8"))}
    assert set(KEY_FIELDS) <= seen


def test_dashboard_searches_are_well_formed():
    sources = json.loads(STUDIO.read_text(encoding="utf-8"))["dataSources"]
    macro = read_conf("macros.conf")["detections"]["definition"]
    for name, source in sources.items():
        query = source["options"]["query"].replace("`detections`", macro)
        assert stages(query)[1] == [], name
    assert SPLUNK_BASE.startswith("`detections`")


def test_view_holds_the_same_dashboard():
    view = (APP / "default" / "data" / "ui" / "views" / "detection_overview.xml").read_text(encoding="utf-8")
    embedded = re.search(r"<!\[CDATA\[(.*?)\]\]>", view, re.S).group(1)
    assert json.loads(embedded) == json.loads(STUDIO.read_text(encoding="utf-8"))


def test_both_dropdowns_offer_every_rule():
    dropdown = json.loads(STUDIO.read_text(encoding="utf-8"))["inputs"]["input_rule"]["options"]["items"]
    assert [i["value"] for i in dropdown] == ["*", *TITLES]
    items = json.loads(WORKBOOK.read_text(encoding="utf-8"))["items"]
    parameters = next(i for i in items if i["type"] == 9)["content"]["parameters"]
    rule = next(p for p in parameters if p["name"] == "Rule")
    assert [i["value"] for i in json.loads(rule["jsonData"])] == TITLES
