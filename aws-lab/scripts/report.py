#!/usr/bin/env python3
"""Build the Results section of the README from the metrics table.

Run in AWS CloudShell (boto3 + credentials are already there):

    python3 report.py                 # print the Markdown block + write the chart
    python3 report.py ../README.md    # update that README in place (run on your laptop)

It computes, per scenario and per detection source, the median / min / max
time-to-detect (TTD) and time-to-fix (TTR), and writes a comparison chart to
docs/ttd_comparison.png. Legacy rows with no verdict (pre-verdict runs) are ignored.
"""

import os
import statistics
import sys
from collections import defaultdict

import boto3
from boto3.dynamodb.conditions import Key

TABLE = os.environ.get("METRICS_TABLE", "adr-lab-metrics")

# playbook -> (friendly name, the Stratus technique it answers)
SCENARIOS = {
    "s3_public": ("Public S3 bucket backdoor", "aws.exfiltration.s3-backdoor-bucket-policy"),
    "cloudtrail_tamper": ("CloudTrail logging disabled", "aws.defense-evasion.cloudtrail-stop"),
    "iam_privesc": ("IAM privilege escalation", "aws.persistence.iam-create-admin-user"),
}
ORDER = ["s3_public", "cloudtrail_tamper", "iam_privesc"]

START, END = "<!-- RESULTS:START -->", "<!-- RESULTS:END -->"


def fnum(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def load_detections():
    table = boto3.resource("dynamodb").Table(TABLE)
    items, kw = [], {"KeyConditionExpression": Key("pk").eq("DETECTION")}
    while True:
        r = table.query(**kw)
        items.extend(r["Items"])
        if "LastEvaluatedKey" not in r:
            return items
        kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]


def summarize(vals):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    return {"n": len(vals), "median": statistics.median(vals), "min": vals[0], "max": vals[-1]}


def fmt(s):
    if s is None:
        return "—"
    if s["n"] == 1:
        return f"{s['median']:.1f}s (n=1)"
    return f"{s['median']:.1f}s (n={s['n']}, {s['min']:.1f}–{s['max']:.1f})"


def compute(items):
    # fast[pb] = list of malicious CloudTrail detections (the real fast-path hits)
    # gd[pb]   = list of GuardDuty detections (real findings; benign only means the
    #            fast path already fixed it before GuardDuty fired)
    # fp[pb]   = count of benign CloudTrail detections (false positives)
    fast_ttd, fast_ttr, gd_ttd, fp = (defaultdict(list), defaultdict(list),
                                      defaultdict(list), defaultdict(int))
    for it in items:
        pb, src, verdict = it.get("playbook"), it.get("source"), it.get("verdict")
        if pb not in SCENARIOS or verdict in (None, "None"):
            continue
        ttd, ttr = fnum(it.get("ttd_seconds")), fnum(it.get("ttr_seconds"))
        if src == "guardduty":
            gd_ttd[pb].append(ttd)
        elif src == "cloudtrail" and verdict == "malicious":
            fast_ttd[pb].append(ttd)
            fast_ttr[pb].append(ttr)
        elif src == "cloudtrail" and verdict == "benign":
            fp[pb] += 1
    return fast_ttd, fast_ttr, gd_ttd, fp


def build_markdown(items):
    fast_ttd, fast_ttr, gd_ttd, fp = compute(items)
    lines = [
        "## Results",
        "",
        START,
        "",
        "Measured in a sandbox account (us-east-1). TTD = time to detect, "
        "TTR = time to fix. Each figure is the median of the runs recorded.",
        "",
        "| Scenario | Fast path TTD<br>(CloudTrail→EventBridge) | GuardDuty TTD | Auto-remediation TTR |",
        "|---|---|---|---|",
    ]
    for pb in ORDER:
        name = SCENARIOS[pb][0]
        f_ttd = summarize(fast_ttd[pb])
        g_ttd = summarize(gd_ttd[pb])
        f_ttr = summarize(fast_ttr[pb])
        gd_cell = fmt(g_ttd) if g_ttd else "**not detected**"
        lines.append(f"| {name} | {fmt(f_ttd)} | {gd_cell} | {fmt(f_ttr)} |")

    total_fp = sum(fp.values())
    lines += [
        "",
        f"**False positives:** {total_fp} benign fast-path detection(s) — the rule "
        "fired on a legitimate change and the playbook found nothing untrusted to remove "
        "(these are excluded from the TTD/TTR figures above).",
        "",
        "### What the numbers show",
        "",
        "- The **fast path (CloudTrail → EventBridge) detects and fixes in seconds**, "
        "closing the window before damage spreads.",
        "- **GuardDuty is far slower** where it fires at all (minutes vs seconds), and "
        "for the S3 backdoor it **never fired**: Stratus shares the bucket with a "
        "specific external account rather than making it public, so GuardDuty's "
        "anonymous-access finding never triggers. Only the fast path caught it.",
        "- Takeaway: signature-style CloudTrail rules and behavioural detection "
        "(GuardDuty) are complementary — the fast path bounds your exposure time, "
        "GuardDuty widens coverage.",
        "",
        "![Time-to-detect: fast path vs GuardDuty](docs/ttd_comparison.png)",
        "",
        END,
    ]
    return "\n".join(lines), (fast_ttd, gd_ttd)


def write_chart(fast_ttd, gd_ttd, out_path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("  (matplotlib not installed — skipping chart. `pip install matplotlib` to enable.)",
              file=sys.stderr)
        return False

    names, fast_vals, gd_vals = [], [], []
    for pb in ORDER:
        f, g = summarize(fast_ttd[pb]), summarize(gd_ttd[pb])
        if not f and not g:
            continue
        names.append(SCENARIOS[pb][0].replace(" ", "\n", 1))
        fast_vals.append(f["median"] if f else 0)
        gd_vals.append(g["median"] if g else 0)

    import numpy as np
    x = np.arange(len(names))
    w = 0.38
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(x - w / 2, fast_vals, w, label="Fast path (CloudTrail)", color="#2563eb")
    ax.bar(x + w / 2, [v if v else 0.0 for v in gd_vals], w, label="GuardDuty", color="#7c3aed")
    ax.set_yscale("symlog")
    ax.set_ylabel("Time to detect (seconds, log scale)")
    ax.set_title("Time to detect: fast path vs GuardDuty")
    ax.set_xticks(x)
    ax.set_xticklabels(names, fontsize=9)
    ax.legend()
    for i, v in enumerate(gd_vals):
        if not v:
            ax.text(x[i] + w / 2, 0.5, "not\ndetected", ha="center", va="bottom", fontsize=8, color="#7c3aed")
    fig.tight_layout()
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    fig.savefig(out_path, dpi=130)
    return True


def main():
    items = load_detections()
    markdown, (fast_ttd, gd_ttd) = build_markdown(items)

    if len(sys.argv) > 1:  # update a README in place
        readme = sys.argv[1]
        base = os.path.dirname(os.path.abspath(readme))
        text = open(readme, encoding="utf-8").read()
        block = markdown.split("## Results\n\n", 1)[1]  # keep existing heading placement
        if START in text and END in text:
            pre = text[: text.index(START)]
            post = text[text.index(END) + len(END):]
            text = pre + block + post
        else:
            text = text.rstrip() + "\n\n" + markdown + "\n"
        open(readme, "w", encoding="utf-8").write(text)
        chart = os.path.join(base, "docs", "ttd_comparison.png")
        ok = write_chart(fast_ttd, gd_ttd, chart)
        print(f"Updated {readme}" + (f" and {chart}" if ok else ""))
    else:  # print the block, write chart to ./docs
        print(markdown)
        write_chart(fast_ttd, gd_ttd, os.path.join("docs", "ttd_comparison.png"))
        print("\n# chart written to docs/ttd_comparison.png", file=sys.stderr)


if __name__ == "__main__":
    main()
