"""Just enough SPL to run this repo's searches on the replay events. Not Splunk, and not a general engine.

Splunk has no offline parser, so without this the 21 searches and the renamed fields would be untested
until someone loads them. It follows the documented semantics where they matter here: in a search, OR
binds tighter than the implied AND; text matches ignore case; a comparison with null is not true.
An unknown command or function raises, so a new rule cannot slip through unchecked.
"""

from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime

Row = dict[str, object]
CTIME = "%m/%d/%Y %H:%M:%S"


# ------------------------------------------------------------- fields from JSON


def text(value: object) -> str:
    """How Splunk shows a JSON value. A JSON null becomes the word null."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


def flatten(value: object, path: str, out: dict[str, list[str]]) -> None:
    if isinstance(value, dict):
        for key, inner in value.items():
            flatten(inner, f"{path}.{key}" if path else key, out)
    elif isinstance(value, list):
        for inner in value:
            flatten(inner, f"{path}{{}}", out)
    else:
        out.setdefault(path, []).append(text(value))


def one(values: list) -> object:
    values = [v for v in values if v is not None]
    return None if not values else values[0] if len(values) == 1 else values


def extract(event: dict) -> Row:
    out: dict[str, list[str]] = {}
    flatten(event, "", out)
    return {k: one(v) for k, v in out.items()}


def spath(source: object, path: str) -> object:
    try:
        nodes = [json.loads(source)] if isinstance(source, str) else []
    except ValueError:
        return None
    for key, many in re.findall(r"([^.{}]+)(\{\})?", path):
        nodes = [n[key] for n in nodes if isinstance(n, dict) and key in n]
        if many:
            nodes = [i for n in nodes if isinstance(n, list) for i in n]
    return one([text(n) for n in nodes])


# ------------------------------------------------------------------ values


def many(value: object) -> list:
    return [] if value is None else value if isinstance(value, list) else [value]


def number(value: object) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def order(value: object) -> tuple:
    n = number(value)
    return (0, n, "") if n is not None else (1, 0, str(value))


def compare(op: str, a: object, b: object) -> bool:
    if isinstance(a, list):
        return any(compare(op, x, b) for x in a)
    if a is None or b is None:
        return False
    x, y = number(a), number(b)
    if x is None or y is None:
        x, y = str(a), str(b)
    ops = {"=": x == y, "==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}
    return ops[op]


# ------------------------------------------------------------- search terms

SEARCH_TOKEN = re.compile(r'\s*(?:(?P<op>!=|=|[(),])|"(?P<quoted>(?:\\.|[^"\\])*)"|(?P<word>[^\s=!(),"]+))')


def unescape(raw: str) -> str:
    return re.sub(r'\\([\\"])', r"\1", raw)


def wildcard(pattern: str, value: str) -> bool:
    regex = ".*".join(re.escape(p) for p in pattern.split("*"))
    return re.fullmatch(regex, value, re.I | re.S) is not None


class Search:
    def __init__(self, source: str):
        self.tokens = []
        position = 0
        source = source.strip()
        while position < len(source):
            m = SEARCH_TOKEN.match(source, position)
            assert m, f"cannot read search at {source[position : position + 40]!r}"
            kind = m.lastgroup
            self.tokens.append((kind, unescape(m[kind]) if kind == "quoted" else m[kind]))
            position = m.end()
        self.i = 0
        self.test = self.conjunction()
        assert self.i == len(self.tokens), f"left over: {self.tokens[self.i :]}"

    def peek(self) -> tuple:
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self, value: str | None = None) -> str:
        token = self.peek()
        assert value is None or token[1] == value, f"wanted {value!r}, found {token}"
        self.i += 1
        return token[1]

    def conjunction(self):
        parts = [self.disjunction()]
        while self.peek() not in ((None, None), ("op", ")")):
            if self.peek() == ("word", "AND"):
                self.take()
            parts.append(self.disjunction())
        return lambda row: all(p(row) for p in parts)

    def disjunction(self):
        parts = [self.negation()]
        while self.peek() == ("word", "OR"):
            self.take()
            parts.append(self.negation())
        return lambda row: any(p(row) for p in parts)

    def negation(self):
        if self.peek() == ("word", "NOT"):
            self.take()
            inner = self.negation()
            return lambda row: not inner(row)
        if self.peek() == ("op", "("):
            self.take()
            inner = self.conjunction()
            self.take(")")
            return inner
        field = self.take()
        op = self.take()
        if op == "IN":
            self.take("(")
            values = [self.take()]
            while self.peek() == ("op", ","):
                self.take()
                values.append(self.take())
            self.take(")")
        else:
            assert op in ("=", "!="), f"unsupported term {field} {op}"
            values = [self.take()]

        def test(row: Row) -> bool:
            present = many(row.get(field))
            hit = any(wildcard(v, str(p)) or compare("=", p, v) for v in values for p in present)
            return bool(present) and not hit if op == "!=" else hit

        return test


# -------------------------------------------------------- eval expressions

EVAL_TOKEN = re.compile(
    r"""\s*(?:(?P<number>\d+(?:\.\d+)?)|"(?P<string>(?:\\.|[^"\\])*)"|'(?P<field>[^']*)'"""
    r"""|(?P<name>[A-Za-z_][\w{}]*)|(?P<op>==|!=|<=|>=|[-+*/.<>=(),]))""",
    re.S,
)


def haversine_safe(fn):
    return lambda *a: None if any(number(x) is None for x in a) else fn(*[number(x) for x in a])


def in_eval_regex(value: object, pattern: str) -> object:
    return None if value is None else any(re.search(pattern, str(v)) for v in many(value))


def mvindex(value: object, i: object) -> object:
    values = many(value)
    return values[int(i)] if -len(values) <= int(i) < len(values) else None


FUNCTIONS = {
    "asin": haversine_safe(math.asin),
    "cos": haversine_safe(math.cos),
    "sin": haversine_safe(math.sin),
    "sqrt": haversine_safe(math.sqrt),
    "pow": haversine_safe(pow),
    "pi": lambda: math.pi,
    "round": haversine_safe(lambda x, d=0: round(x, int(d)) if d else float(round(x))),
    "min": lambda *a: min((x for x in a if x is not None), key=order),
    "max": lambda *a: max((x for x in a if x is not None), key=order),
    "coalesce": lambda *a: next((x for x in a if x is not None), None),
    "if": lambda test, yes, no: yes if test is True else no,
    "in": lambda value, *options: any(compare("=", value, o) for o in options),
    "isnotnull": lambda x: x is not None,
    "isnull": lambda x: x is None,
    "lower": lambda x: None if x is None else str(x).lower(),
    "match": in_eval_regex,
    "mvindex": mvindex,
    "mvjoin": lambda x, sep: None if x is None else sep.join(str(v) for v in many(x)),
    "mvzip": lambda a, b, sep=",": one([f"{x}{sep}{y}" for x, y in zip(many(a), many(b), strict=False)]),
    "null": lambda: None,
    "replace": lambda x, pattern, new: None if x is None else re.sub(pattern, new, str(x)),
    "split": lambda x, sep: None if x is None else one(str(x).split(sep)),
    "strptime": lambda x, f: None if x is None else datetime.strptime(x, f).replace(tzinfo=UTC).timestamp(),
}


class Eval:
    LEVELS = (("=", "==", "!=", "<", ">", "<=", ">="), ("+", "-", "."), ("*", "/"))

    def __init__(self, source: str):
        self.tokens, position, source = [], 0, source.strip()
        while position < len(source):
            m = EVAL_TOKEN.match(source, position)
            assert m, f"cannot read eval at {source[position : position + 40]!r}"
            kind = m.lastgroup
            self.tokens.append((kind, unescape(m[kind]) if kind == "string" else m[kind]))
            position = m.end()
        self.i = 0

    def peek(self) -> tuple:
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self, value: str | None = None) -> tuple:
        token = self.peek()
        assert value is None or token[1] == value, f"wanted {value!r}, found {token}"
        self.i += 1
        return token

    def assignments(self) -> list[tuple]:
        out = []
        while True:
            target = self.take()[1]
            self.take("=")
            out.append((target, self.either()))
            if self.peek() != ("op", ","):
                break
            self.take()
        assert self.i == len(self.tokens), f"left over: {self.tokens[self.i :]}"
        return out

    def whole(self):
        out = self.either()
        assert self.i == len(self.tokens), f"left over: {self.tokens[self.i :]}"
        return out

    def either(self):
        parts = [self.both()]
        while self.peek() == ("name", "OR"):
            self.take()
            parts.append(self.both())
        return parts[0] if len(parts) == 1 else lambda r: any(p(r) is True for p in parts)

    def both(self):
        parts = [self.inverse()]
        while self.peek() == ("name", "AND"):
            self.take()
            parts.append(self.inverse())
        return parts[0] if len(parts) == 1 else lambda r: all(p(r) is True for p in parts)

    def inverse(self):
        if self.peek() == ("name", "NOT"):
            self.take()
            inner = self.inverse()
            return lambda r: inner(r) is not True
        return self.binary(0)

    def binary(self, level: int):
        if level == len(self.LEVELS):
            return self.atom()
        left = self.binary(level + 1)
        while True:
            kind, op = self.peek()
            if level == 0 and (kind, op) == ("name", "IN"):
                self.take()
                left = self.call("in", first=left)
            elif kind == "op" and op in self.LEVELS[level]:
                self.take()
                left = self.apply(op, left, self.binary(level + 1))
            else:
                return left

    @staticmethod
    def apply(op: str, a, b):
        if op in Eval.LEVELS[0]:
            return lambda r: compare(op, a(r), b(r))
        if op == ".":
            return lambda r: concat(a(r), b(r))
        arithmetic = {
            "+": lambda x, y: x + y,
            "-": lambda x, y: x - y,
            "*": lambda x, y: x * y,
            "/": lambda x, y: x / y if y else None,
        }[op]
        return lambda r: haversine_safe(arithmetic)(a(r), b(r))

    def call(self, name: str, first=None):
        fn = FUNCTIONS[name]
        self.take("(")
        args = [first] if first else []
        while self.peek() != ("op", ")"):
            args.append(self.either())
            if self.peek() == ("op", ","):
                self.take()
        self.take(")")
        return lambda r: fn(*[a(r) for a in args])

    def atom(self):
        kind, value = self.take()
        if kind == "number":
            return lambda r: float(value)
        if kind == "string":
            return lambda r: value
        if kind == "field":
            return lambda r: r.get(value)
        if kind == "name":
            return self.call(value) if self.peek() == ("op", "(") else lambda r: r.get(value)
        assert value == "(", f"unexpected {value!r}"
        inner = self.either()
        self.take(")")
        return inner


def concat(a: object, b: object) -> str | None:
    return None if a is None or b is None else shown(a) + shown(b)


def shown(value: object) -> str:
    return str(int(value)) if isinstance(value, float) and value.is_integer() else str(value)


# ----------------------------------------------------------------- commands

AGGREGATE = re.compile(r"(\w+)(?:\(((?:[^()]|\([^()]*(?:\([^()]*\)[^()]*)*\))*)\))?(?:\s+(?:AS|as)\s+(\S+))?")


def aggregate(name: str, rows: list[Row], expression: str | None) -> object:
    if expression is None:
        return len(rows)
    if expression.startswith("eval("):
        fn = Eval(expression[5:-1]).whole()
        values = [v for r in rows for v in many(fn(r))]
    else:
        values = [v for r in rows for v in many(r.get(expression))]
    if name == "values":
        return one(sorted({shown(v) for v in values}))
    if name == "dc":
        return len({shown(v) for v in values})
    if name == "count":
        return len(values)
    if name == "sum":
        return sum(number(v) or 0 for v in values)
    picks = {"min": lambda v: min(v, key=order), "max": lambda v: max(v, key=order)}
    picks |= {"first": lambda v: v[0], "last": lambda v: v[-1]}
    return picks[name](values) if values else None


def aggregates(source: str) -> tuple[list[tuple], list[str]]:
    source, _, by = re.sub(r"\s+", " ", source).partition(" BY ")
    found = [(m[1], m[2], m[3]) for m in AGGREGATE.finditer(source)]
    return [(f, x, n or (f"{f}({x})" if x else f)) for f, x, n in found], by.split()


def groups(rows: list[Row], by: list[str]) -> dict[tuple, list[Row]]:
    out: dict[tuple, list[Row]] = {}
    for row in rows:
        if all(row.get(b) is not None for b in by):
            out.setdefault(tuple(str(row[b]) for b in by), []).append(row)
    return out


def stats(rows: list[Row], source: str) -> list[Row]:
    wanted, by = aggregates(source)
    made = groups(rows, by) if by else {(): rows}
    return [
        {**{b: g[0][b] for b in by}, **{n: aggregate(f, g, x) for f, x, n in wanted}} for g in made.values()
    ]


def eventstats(rows: list[Row], source: str) -> list[Row]:
    wanted, by = aggregates(source)
    for group in groups(rows, by).values():
        found = {n: aggregate(f, group, x) for f, x, n in wanted}
        for row in group:
            row.update(found)
    return rows


def streamstats(rows: list[Row], source: str) -> list[Row]:
    options = dict(re.findall(r"\b(time_window|window|current)=(\S+)", source))
    wanted, by = aggregates(re.sub(r"\b(time_window|window|current)=\S+\s*", "", source))
    for group in groups(rows, by).values():
        history = [dict(r) for r in group]
        for i, row in enumerate(group):
            seen = history[: i + (options.get("current") != "f")]
            if "window" in options:
                seen = seen[-int(options["window"]) :]
            if "time_window" in options:
                span = int(options["time_window"].rstrip("m")) * 60
                seen = [h for h in seen if h["_time"] > row["_time"] - span]
            row.update({n: aggregate(f, seen, x) for f, x, n in wanted if seen})
    return rows


def sort(rows: list[Row], source: str) -> list[Row]:
    source = re.sub(r"(^|\s)([-+])\s+", r"\1\2", source.strip())
    words = source.split()
    limit = int(words.pop(0)) if words[0].isdigit() else 10000
    for word in reversed(words):
        name = word.lstrip("+-")
        known = [r for r in rows if r.get(name) is not None]
        rest = [r for r in rows if r.get(name) is None]
        rows = sorted(known, key=lambda r: order(r[name]), reverse=word.startswith("-")) + rest
    return rows[:limit] if limit else rows


def rex(rows: list[Row], source: str) -> list[Row]:
    options, pattern = re.fullmatch(r'((?:\w+=\S+\s+)*)"(.*)"', source.strip(), re.S).groups()
    options = dict(o.split("=") for o in options.split())
    compiled = re.compile(re.sub(r"\(\?<(\w+)>", r"(?P<\1>", pattern.replace('\\"', '"')))
    limit = int(options.get("max_match", 1))
    for row in rows:
        found = [m for v in many(row.get(options["field"])) for m in compiled.finditer(str(v))][:limit]
        for name in compiled.groupindex if found else ():
            row[name] = one([m[name] for m in found])
    return rows


def mvexpand(rows: list[Row], field: str) -> list[Row]:
    return [{**r, field: v} for r in rows for v in (many(r.get(field)) or [None])]


def makemv(rows: list[Row], source: str) -> list[Row]:
    option, value, field = re.fullmatch(r'(delim|tokenizer)="(.*?)"\s+(\w+)', source).groups()
    for row in rows:
        whole = "\n".join(str(v) for v in many(row.get(field)))
        row[field] = one(whole.split(value) if option == "delim" else re.findall(value, whole))
    return rows


def rename(rows: list[Row], source: str) -> list[Row]:
    pairs = re.findall(r"(\S+)\s+AS\s+([^\s,]+)", source)
    for row in rows:
        for old, new in pairs:
            row.pop(new, None)
            if old in row:
                row[new] = row.pop(old)
    return rows


def run(stages: list[str], rows: list[Row]) -> list[Row]:
    """Run a split pipeline. The first stage is the base search, the rest start with a command."""
    rows = [dict(r) for r in rows]
    if stages[0]:
        rows = [r for r in rows if Search(stages[0]).test(r)]
    for stage in stages[1:]:
        command, _, rest = stage.partition(" ")
        command, rest = command.strip(), rest.strip()
        if "\n" in command:
            command, rest = stage.split(None, 1)
        if command == "eval":
            for target, fn in Eval(rest).assignments():
                for row in rows:
                    row[target] = fn(row)
        elif command == "where":
            test = Eval(rest).whole()
            rows = [r for r in rows if test(r) is True]
        elif command == "search":
            test = Search(rest).test
            rows = [r for r in rows if test(r)]
        elif command == "regex":
            field, pattern = re.fullmatch(r'(\S+?)="(.*)"', rest).groups()
            rows = [r for r in rows if any(re.search(pattern, str(v)) for v in many(r.get(field)))]
        elif command == "convert":
            for field in re.findall(r"ctime\((\w+)\)", rest):
                for row in rows:
                    if (n := number(row.get(field))) is not None:
                        row[field] = datetime.fromtimestamp(n, UTC).strftime(CTIME)
        elif command == "spath":
            options = dict(o.split("=", 1) for o in rest.split())
            for row in rows:
                row[options["output"]] = spath(row.get(options.get("input", "_raw")), options["path"])
        elif command in ("table", "fields"):
            rows = [{f: r.get(f) for f in rest.split()} for r in rows]
        elif command == "dedup":
            rows = list({str(r[rest]): r for r in reversed(rows) if r.get(rest) is not None}.values())[::-1]
        else:
            handlers = {
                "eventstats": eventstats,
                "makemv": makemv,
                "mvexpand": mvexpand,
                "rename": rename,
                "rex": rex,
                "sort": sort,
                "stats": stats,
                "streamstats": streamstats,
            }
            rows = handlers[command](rows, rest)
    return rows
