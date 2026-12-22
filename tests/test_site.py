"""The site has to show every rule, and no link inside it may lead nowhere."""

import html
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_site import BLOB, FORMATS, build, highlight  # noqa: E402

RULES = json.loads((ROOT / "coverage" / "coverage.json").read_text(encoding="utf-8"))["rules"]
VOID = {"meta", "link", "img", "input", "br", "hr"}


class Page(HTMLParser):
    def __init__(self, path: Path):
        super().__init__()
        self.links, self.ids, self.stack, self.problems = [], set(), [], []
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.links += [attrs[k] for k in ("href", "src") if k in attrs]
        if "id" in attrs:
            if attrs["id"] in self.ids:
                self.problems.append(f"duplicate id {attrs['id']}")
            self.ids.add(attrs["id"])
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag not in VOID and (not self.stack or self.stack.pop() != tag):
            self.problems.append(f"unexpected </{tag}>")


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build(out)
    return out


def test_every_rule_is_listed_and_has_a_page(site):
    index = (site / "index.html").read_text(encoding="utf-8")
    for rule in RULES:
        assert f'href="rules/{rule["slug"]}.html"' in index
        page = (site / "rules" / f"{rule['slug']}.html").read_text(encoding="utf-8")
        assert all(f'id="panel-{fmt}"' in page for fmt in FORMATS)
        assert "Triage steps" in page


def test_every_technique_is_on_the_matrix(site):
    index = (site / "index.html").read_text(encoding="utf-8")
    cells = set(re.findall(r'class="cell n\d" data-technique="([^"]+)"', index))
    assert cells == {t["id"] for r in RULES for t in r["techniques"]}


def test_html_is_balanced_and_links_resolve(site):
    pages = {p: Page(p) for p in site.rglob("*.html")}
    assert len(pages) == len(RULES) + 1
    broken = []
    for path, page in pages.items():
        broken += [f"{path.name}: {p}" for p in page.problems]
        broken += [f"{path.name}: unclosed {t}" for t in page.stack]
        for link in (x.split("?")[0] for x in page.links):
            if link.startswith(f"{BLOB}/"):
                target = ROOT / link.removeprefix(f"{BLOB}/").split("#")[0]
            elif link.startswith(("http", "#")):
                continue
            else:
                target = path.parent / link.split("#")[0]
                target = target / "index.html" if link.split("#")[0].endswith("/") else target
            if not target.exists():
                broken.append(f"{path.name}: {link}")
    assert not broken


def test_navigator_layer_unfolds_covered_subtechniques():
    layer = json.loads((ROOT / "coverage" / "attack-navigator-layer.json").read_text(encoding="utf-8"))
    entries = {(t["techniqueID"], t["tactic"]): t for t in layer["techniques"]}
    assert len(entries) == len(layer["techniques"])
    for tid, tactic in entries:
        if "." in tid:
            assert entries[tid.split(".")[0], tactic]["showSubtechniques"]


def test_highlighting_keeps_the_code():
    for rule in RULES:
        for fmt in FORMATS:
            code = (ROOT / rule["files"][fmt]).read_text(encoding="utf-8")
            plain = re.sub(r"</?span[^>]*>", "", highlight(code, fmt))
            assert html.unescape(plain) == code
