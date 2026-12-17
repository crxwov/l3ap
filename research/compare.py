"""Reproduce the paired descriptive analysis using only Python 3.10+ and public reports."""
from collections import Counter, defaultdict
from datetime import datetime
import io
import json
import re
from urllib.request import urlopen
from zipfile import ZipFile

REVISION = "8d206a6cd555604b048f9c5b6c226602b2bda53d"
URL = "https://codeload.github.com/tiredvpn/tiredvpn-measurements/zip/" + REVISION
PATTERN = r"/reports/(2026-\d\d-\d\d)/(megafon|rostelecom)(_srv2)?\.json$"


def load_reports():
    reports = {}
    statuses = Counter()
    with urlopen(URL, timeout=25) as response, ZipFile(io.BytesIO(response.read())) as archive:
        for name in archive.namelist():
            match = re.search(PATTERN, name)
            if not match:
                continue
            date, network, suffix = match.groups()
            report = json.loads(archive.read(name))
            t = datetime.fromisoformat(report["generated_at"].replace("Z", "+00:00"))
            assert date == t.date().isoformat()
            rows = {s["id"]: (s["name"], s["status"]) for s in report["strategies"]}
            assert len(rows) == len(report["strategies"]) == report["summary"]["total"]
            key = (date, network, bool(suffix))
            assert key not in reports
            reports[key] = (t, report["version"], rows)
            statuses.update(status for _, status in rows.values())
    print("reports, dates, status:", len(reports), len({key[0] for key in reports}), statuses)
    assert statuses == Counter(ok=5086, timeout=505, blocked=119)
    return reports


def compare(reports):
    totals = defaultdict(Counter)
    groups = {k: defaultdict(Counter) for k in ("strategy", "date", "month")}
    for (date, network, second), (t, version, a) in sorted(reports.items()):
        if not second:
            continue
        t2, version2, b = reports[date, network, False]
        if version != version2 or abs((t - t2).total_seconds()) > 600:
            continue
        counts = totals[network]
        counts["days"] += 1
        for strategy in a.keys() & b.keys():
            assert a[strategy][0] == b[strategy][0]
            successes = (a[strategy][1] == "ok") + (b[strategy][1] == "ok")
            counts[("neither", "different", "both")[successes]] += 1
            counts["pairs"] += 1
            for kind, token in (("strategy", strategy), ("date", date), ("month", date[:7])):
                groups[kind][token]["pairs"] += 1
                groups[kind][token]["different"] += int(successes == 1)

    total = sum(totals.values(), Counter())
    assert total["pairs"] == 2836 and total["different"] == 400
    for network, counts in [*totals.items(), ("combined", total)]:
        print(network, counts, f"{counts['different'] / counts['pairs']:.2%}")
    for kind, group in groups.items():
        rates = [(total["different"] - v["different"]) / (total["pairs"] - v["pairs"])
                 for v in group.values()]
        print(f"Leave one {kind} out ({len(group)} groups): {min(rates):.2%} to {max(rates):.2%}")
    print("Monthly counts:", dict(groups["month"]))


if __name__ == "__main__":
    compare(load_reports())
