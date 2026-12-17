"""Paired availability summary. Data by Freedom Checker / Ateo Digital, CC BY 4.0.
https://ateo.digital/snapshot/ , GitHub freedomcomedelivery/ateo.digital.
Only grouped counts are retained, without network, service or target identifiers.
"""

import csv
import hashlib
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def grouped_csv(folder):
    pins = json.loads(Path("weekly-sha.json").read_text(encoding="utf-8-sig"))
    result = []
    for day, sha in pins.items():
        data = (folder / (day + ".csv")).read_bytes()
        header = f"blob {len(data)}\0".encode()
        if hashlib.sha1(header + data).hexdigest() != sha:
            raise ValueError(f"{day}: changed source version")
        groups = defaultdict(list)
        for r in csv.DictReader(io.StringIO(data.decode("utf-8-sig"))):
            key = tuple(
                r[k]
                for k in (
                    "window_hours",
                    "region",
                    "provider",
                    "provider_type",
                    "target",
                )
            )
            groups[key].append(r)
        for key, rows in groups.items():
            direct = [r["status"] for r in rows if r["kind"] == "direct"]
            vpn = [r for r in rows if r["kind"] == "vpn"]
            assert len(direct) <= 1 and len(vpn) == len({r["service"] for r in vpn})
            assert len(rows) == len(vpn) + len(direct)
            assert all(r["protocol"] == "xray" for r in vpn)
            c = Counter(r["status"] for r in vpn)
            assert set(c) <= {"ok", "fail", "warn", "error"}
            result.append(
                dict(
                    day=day,
                    window=key[0],
                    direct=direct[0] if direct else "absent",
                    **{k: str(c[k]) for k in ("ok", "fail", "warn", "error")},
                )
            )
    return result


def tabulate(rows):
    eligible = [r for r in rows if int(r["ok"]) + int(r["fail"]) >= 2]
    mixed = [r for r in eligible if int(r["ok"]) and int(r["fail"])]
    return {
        "groups": len(rows),
        "comparable": len(eligible),
        "mixed": len(mixed),
        "days": len({r["day"] for r in eligible}),
        "mixed_days": len({r["day"] for r in mixed}),
    }


if __name__ == "__main__":
    with open("paired-weekly.csv", encoding="utf-8-sig", newline="") as src:
        rows = list(csv.DictReader(src))
    if len(sys.argv) > 1:
        assert rows == grouped_csv(Path(sys.argv[1]))
    report = {}
    for hours in ("24", "48"):
        group = [r for r in rows if r["window"] == hours]
        report[hours] = {
            "all": tabulate(group),
            "direct_ok": tabulate([r for r in group if r["direct"] == "ok"]),
            "strict": tabulate(
                [
                    r
                    for r in group
                    if r["direct"] == "ok" and r["warn"] == r["error"] == "0"
                ]
            ),
        }
    print(report)
    Path("weekly.json").write_text(json.dumps(report, indent=2) + "\n")
