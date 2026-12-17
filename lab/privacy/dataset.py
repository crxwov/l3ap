"""Streaming USBVPN2022 reduction. No IP addresses, ports, contents or timestamps retained."""

import hashlib
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

MD5 = "35a4aef78526440cd6e352de49c4daf2"
SIZE = re.compile(rb'"bytes"\s*:\s*"?(-?\d+)')
COUNT = re.compile(rb'"packets"\s*:\s*"?(\d+)')
PROTO = re.compile(rb'"ip_proto"\s*:\s*"(\w+)"')
WIDTH = 32


def extract(stream, block=4 * 1024 * 1024):
    # The published JSON ends each packet on a separate line. Align at a full
    # record, and preserve the unfinished window unless the flow changes.
    summary = Counter()
    chunks = defaultdict(list)
    flow = -1
    family = None
    tail = np.empty((0, 2), dtype=np.int32)
    while raw := stream.read(block):
        suffix = []
        while line := stream.readline():
            suffix.append(line)
            if line.strip() in (b"}", b"},"):
                break
        pieces = PROTO.split(raw + b"".join(suffix))
        for i in range(0, len(pieces), 2):
            if i:
                family = pieces[i - 1].decode()
                tail = np.empty((0, 2), dtype=np.int32)
                flow += 1
                summary["flows"] += 1
            segment = pieces[i]
            sizes = SIZE.findall(segment)
            counts = COUNT.findall(segment)
            if len(sizes) != len(counts) or len(sizes) != segment.count(b'"bytes"'):
                raise ValueError("unparsed record")
            if not sizes:
                continue
            if family is None:
                raise ValueError("missing protocol")
            values = np.asarray(sizes, dtype=np.int32)
            weights = np.asarray(counts, dtype=np.int32)
            if weights.min() < 1:
                raise ValueError("invalid packet count")
            summary["records"] += len(sizes)
            summary["packets"] += int(weights.sum())
            summary["aggregates"] += int((weights > 1).sum())
            joined = np.vstack((tail, np.column_stack((values, weights))))
            stop = len(joined) // WIDTH * WIDTH
            tail = joined[stop:].copy()
            if stop:
                win = joined[:stop].reshape(-1, WIDTH, 2)
                record = np.empty((len(win), WIDTH + 2), dtype=np.int32)
                record[:, 0] = flow
                record[:, 1] = win[:, :, 1].max(axis=1)
                record[:, 2:] = win[:, :, 0]
                chunks[family].append(record)
    result = {name: np.vstack(parts) for name, parts in chunks.items()}
    return result, dict(summary)


def load_archive(path):
    with open(path, "rb") as f:
        if hashlib.file_digest(f, "md5").hexdigest() != MD5:
            raise ValueError("unexpected archive")
    dest = Path("windows")
    dest.mkdir(exist_ok=True)
    stats = {}
    with zipfile.ZipFile(path) as z:
        for entry in z.infolist():
            if not entry.filename.endswith(".json"):
                continue
            label, activity = entry.filename.split("/")[-2:]
            key = label + "_" + Path(activity).stem
            if not re.fullmatch(r"[a-zA-Z0-9_ ]+", key) or key in stats:
                raise ValueError("bad member label")
            with z.open(entry) as stream:
                arrays, summary = extract(stream)
            np.savez(dest / (key + ".npz"), **arrays)
            summary["groups"] = {
                proto: {
                    "windows": len(a),
                    "flows": len(np.unique(a[:, 0])),
                    "individual": int(sum(a[:, 1] == 1)),
                }
                for proto, a in arrays.items()
            }
            stats[key] = summary
            print(key, summary.get("records", 0), flush=True)
    if len(stats) != 35:
        raise ValueError("incomplete export")
    Path("summary.json").write_text(json.dumps(stats, indent=2))


if __name__ == "__main__":
    load_archive(sys.argv[1])
