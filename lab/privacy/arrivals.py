"""Aggregate timing sanity check. No network access or retained per-flow data."""

import hashlib
import json
import re
import sys
import zipfile
from collections import Counter
from datetime import datetime
from itertools import groupby, islice, pairwise
from pathlib import Path

from dataset import COUNT, MD5, PROTO, SIZE

LIMIT = 255
START = re.compile(rb'"timestamp_start"\s*:\s*"([^"]+)"')


def digest(rows):
    out = Counter(
        flows=1,
        packets=len(rows),
        runs=0,
        multi=0,
        split=0,
        wide=0,
        split_bytes=0,
        bytes=0,
    )
    for _, values in groupby(rows, lambda x: x[1] > 0):
        group = list(values)
        span = group[-1][0] - group[0][0]
        volume = sum(abs(x) for _, x in group)
        out["pairs"] += len(group) == 2
        out["pairs_wide"] += len(group) == 2 and span >= 2
        out["runs"] += 1
        out["bytes"] += volume
        out["multi"] += len(group) > 1
        out["split"] += span > 0
        out["wide"] += span >= 2
        out["split_bytes"] += volume if span > 0 else 0
    out["has_split"] = int(out["split"] > 0)
    out["has_multi"] = int(out["multi"] > 0)
    out["has_wide"] = int(out["wide"] > 0)
    return out


def record(total, rows):
    if rows:
        for key, n in digest(rows).items():
            total[key] = total.get(key, 0) + n


def prefix(sizes, counts, dates):
    if not sizes or len(sizes) != len(counts) or len(sizes) != len(dates):
        return "missing", []
    if any(w != b"1" for w in counts):
        return "aggregate", []
    lengths = list(map(int, sizes))
    if 0 in lengths:
        return "empty", []
    times = [datetime.fromisoformat(x.decode("ascii")) for x in dates]
    if times != sorted(times):
        return "order", []
    day = times[0].toordinal()

    def millis(t):
        return (
            (((t.toordinal() - day) * 24 + t.hour) * 60 + t.minute) * 60000
            + t.second * 1000
            + t.microsecond // 1000
        )

    return "ok", [(millis(t), n) for t, n in zip(times, lengths, strict=True)]


def usb_prefixes(stream, block=4 * 1024 * 1024):
    tcp = False
    sizes, counts, dates = [], [], []
    while raw := stream.read(block):
        suffix = []
        while line := stream.readline():
            suffix.append(line)
            if line.strip() in (b"}", b"},"):
                break
        pieces = PROTO.split(raw + b"".join(suffix))
        for i in range(0, len(pieces), 2):
            if i:
                if tcp:
                    yield prefix(sizes, counts, dates)
                sizes, counts, dates = [], [], []
                tcp = pieces[i - 1] == b"tcp"
            if not tcp or len(sizes) >= LIMIT:
                continue
            take = LIMIT - len(sizes)
            for out, rx in ((sizes, SIZE), (counts, COUNT), (dates, START)):
                out.extend(m[1] for m in islice(rx.finditer(pieces[i]), take))
    if tcp:
        yield prefix(sizes, counts, dates)


def reduce_flows(flows):
    counts = Counter()
    groups = {
        k: {} for k in ("all", "all_gt100", "primary", "primary_gt100", "primary_gt512")
    }
    for reason, rows in flows:
        counts[reason] += 1
        if reason != "ok":
            continue
        if (
            len(rows) > LIMIT
            or not rows
            or any(n == 0 for t, n in rows)
            or any(t > s for (t, _), (s, _) in pairwise(rows))
        ):
            raise ValueError("invalid input prefix")
        filtered = [(t, x) for t, x in rows if abs(x) > 100]
        record(groups["all"], rows)
        record(groups["all_gt100"], filtered)
        if len(rows) >= 32 and len({n > 0 for _, n in rows}) == 2:
            record(groups["primary"], rows)
            record(groups["primary_gt100"], filtered)
            record(
                groups["primary_gt512"], [(t, x) for t, x in filtered if abs(x) > 512]
            )
    return {"selection": dict(counts), **groups}


def local(view="whole"):
    def packets(r):
        rows = r["packets"]
        if view == "whole":
            return [(t // 1000, n) for t, n, *_ in rows[:LIMIT]]
        if view == "payload_prefix":
            rows = rows[:LIMIT]
        elif view != "payload":
            raise ValueError("unknown view")
        return [(t // 1000, w if n > 0 else -w) for t, n, w, _ in rows if w][:LIMIT]

    with Path("../packing/sessions.jsonl").open() as f:
        rows = (json.loads(line) for line in islice(f, 3200, 4800))
        return reduce_flows(("ok", packets(r)) for r in rows)


def usb(path):
    with open(path, "rb") as f:
        if hashlib.file_digest(f, "md5").hexdigest() != MD5:
            raise ValueError("unexpected archive")
    output = {
        "loopback": local(),
        "payload": local("payload"),
        "payload_prefix": local("payload_prefix"),
    }
    with zipfile.ZipFile(path) as src:
        for info in src.infolist():
            if (
                not info.filename.endswith(".json")
                or info.filename.split("/")[-2] != "Non VPN"
            ):
                continue
            name = Path(info.filename).stem
            with src.open(info) as f:
                output[name] = reduce_flows(usb_prefixes(f))
            print(name, output[name]["selection"], flush=True)
    if set(output) != {
        "loopback",
        "payload",
        "payload_prefix",
        "ssh",
        "mail",
        "streaming",
        "non_streaming",
        "meet",
    }:
        raise ValueError("incomplete inputs")
    return output


if __name__ == "__main__":
    Path("arrivals.json").write_text(json.dumps(usb(sys.argv[1]), indent=2) + "\n")
