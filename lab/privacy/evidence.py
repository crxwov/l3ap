"""Aggregate tiredvpn-measurements (CC BY 4.0), no network.
https://github.com/tiredvpn/tiredvpn-measurements
"""

import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).parent
ZIP_SHA256 = "ce26c8581c1392171e5b0ed413d7b9f16d54ddaf6ceda40624bf1d03cdcfafd8"
LABEL = "REALITY Protocol"


def parse_tables(text):
    tables = {}
    columns = None
    for line in text.splitlines():
        if line.startswith("### "):
            node = line.strip().split()[-1]
            if node in tables:
                raise ValueError("duplicate node")
            tables[node] = {}
            columns = None
        if not line.startswith("|"):
            continue
        label, *cells = [s.strip() for s in line.strip("|").split("|")]
        if label == "Strategy":
            if len(set(cells)) != len(cells):
                raise ValueError("duplicate provider")
            columns = cells
            tables[node] = {x: {} for x in columns}
        elif columns and not label.startswith("-"):
            for name, value in zip(columns, cells, strict=True):
                col = tables[node][name]
                if label in col or value[:1] not in ("✅", "❌"):
                    raise ValueError("unexpected data")
                col[label] = value.startswith("✅")
    return tables


def paired(day, tables):
    a, b = tables["A"], tables["N"]
    for isp in sorted(a.keys() & b.keys()):
        cols = a[isp], b[isp]
        if not all(LABEL in col for col in cols):
            continue
        left, right = [
            {k for k, ok in col.items() if ok and k != LABEL} for col in cols
        ]
        pattern = tuple(c[LABEL] for c in cols)
        yield {
            "day": day,
            "provider": isp,
            "pattern": pattern,
            "successes": sum(pattern),
            "common": len(left & right),
            "both_live": bool(left and right),
            "common_all": len((a[isp].keys() & b[isp].keys()) - {LABEL}),
        }


def summarize(rows):
    by_day = defaultdict(list)
    counts = Counter()
    for r in rows:
        counts[r["successes"]] += 1
        by_day[r["day"]].append(int(r["successes"] == 1))
    return {
        "pairs": len(rows),
        "both_ok": counts[2],
        "both_failed": counts[0],
        "discordant": counts[1],
        "days": len(by_day),
        "days_with_disagreement": sum(any(x) for x in by_day.values()),
        "fraction_by_day": round(mean(mean(x) for x in by_day.values()), 6)
        if rows
        else None,
    }


def dependence(rows):
    # Consecutive runs describe temporal dependence, not separate causes.
    previous = {}
    streaks = []
    sides = Counter()
    for r in sorted(rows, key=lambda x: x["day"]):
        day = date.fromisoformat(r["day"])
        provider = r["provider"]
        if r["successes"] != 1:
            previous.pop(provider, None)
            continue
        pattern = r["pattern"]
        sides[pattern] += 1
        if provider in previous:
            prev, side, k = previous[provider]
            if (day - prev).days == 1 and side == pattern:
                streaks[k] += 1
                previous[provider] = (day, pattern, k)
                continue
        previous[provider] = (day, pattern, len(streaks))
        streaks.append(1)
    return {
        "orientation_counts": sorted([sides[(True, False)], sides[(False, True)]]),
        "discordant_runs": len(streaks),
        "max_consecutive_days": max(streaks, default=0),
        "sum_discordant_days": sum(streaks),
    }


def reduce_archive(path):
    rows = []
    raw = defaultdict(dict)
    with zipfile.ZipFile(path) as archive:
        if archive.comment != b"8d206a6cd555604b048f9c5b6c226602b2bda53d":
            raise ValueError("unexpected source revision")
        for member in sorted(archive.namelist()):
            day = re.search(r"/(2026-\d\d-\d\d)/report\.md$", member)
            if day:
                rows.extend(paired(day[1], parse_tables(archive.read(member).decode())))
            detail = re.search(
                r"/reports/(2026-\d\d-\d\d)/(megafon|rostelecom)(_srv2)?\.json$", member
            )
            if detail:
                d, network, node = detail.groups()
                item = json.loads(archive.read(member))
                labels = [s["status"] for s in item["strategies"] if s["name"] == LABEL]
                if len(labels) != 1 or bool(node) in raw[d, network]:
                    raise ValueError("ambiguous REALITY record")
                raw[d, network][bool(node)] = (
                    labels[0],
                    datetime.fromisoformat(item["generated_at"]),
                    item["version"],
                )
    ids = {}
    complete = {key for key, v in raw.items() if len(v) == 2}
    assert complete == {(r["day"], r["provider"].lower()) for r in rows}
    for r in rows:
        key = (r["day"], r["provider"].lower())
        pair = raw[key]
        statuses = tuple(pair[which][0] for which in (False, True))
        if tuple(s == "ok" for s in statuses) != r["pattern"]:
            raise ValueError("JSON and Markdown disagree")
        gap = abs((pair[False][1] - pair[True][1]).total_seconds())
        if gap > 600 or pair[False][2] != pair[True][2]:
            raise ValueError("incomparable versions or time windows")
        r["report_gap_seconds"] = gap
        r["statuses"] = sorted(statuses)
        r["provider"] = ids.setdefault(key[1], len(ids))
    return rows


def evaluate(rows):
    for r in rows:
        r["pattern"] = tuple(r["pattern"])
        if r["successes"] != r["statuses"].count("ok") or r["successes"] != sum(
            r["pattern"]
        ):
            raise ValueError("inconsistent status")
    gaps = [r["report_gap_seconds"] for r in rows]
    outcomes = Counter(
        status
        for r in rows
        if r["successes"] == 1
        for status in r["statuses"]
        if status != "ok"
    )
    strict = Counter(
        status
        for r in rows
        if r["common"] == r["common_all"] and r["successes"] == 1
        for status in r["statuses"]
        if status != "ok"
    )

    if (len(rows), sum(r["successes"] == 1 for r in rows)) != (144, 114):
        raise ValueError("baseline changed")
    return {
        "all": summarize(rows),
        "discordant_failure_label": dict(outcomes),
        "strict_failure_label": dict(strict),
        "report_gaps_seconds": [min(gaps), median(gaps), max(gaps)],
        "dependence": dependence(rows),
        "other_success_each": summarize([r for r in rows if r["both_live"]]),
        "same_other_success": summarize([r for r in rows if r["common"]]),
        "three_common": summarize([r for r in rows if r["common"] >= 3]),
        "all_controls_ok": summarize(
            [r for r in rows if r["common_all"] and r["common"] == r["common_all"]]
        ),
        "monthly": {
            m: summarize([r for r in rows if r["day"][:7] == m])
            for m in sorted({r["day"][:7] for r in rows})
        },
    }


if __name__ == "__main__":
    data = ROOT / "report-pairs.json"
    if len(sys.argv) > 1:
        extracted = reduce_archive(Path(sys.argv[1]))
        data.write_text(json.dumps(extracted, indent=2))
    report = evaluate(json.loads(data.read_text()))
    (ROOT / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["dependence"])
