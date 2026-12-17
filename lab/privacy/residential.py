"""Aggregate only the declared fields of the two published, pre-tunnel tables."""

import hashlib
import json
import sys
from itertools import accumulate
from pathlib import Path

from arrivals import LIMIT, reduce_flows

HASHES = (
    "e72f17911e5d4c68114b50659f7ea6f965264b22a7aab93f80c2e5f2913d82ac",
    "07465a40f6d24376f2f745ed33da7e026e4e8ccddfc6c51861f74fc3cf629637",
)
COLUMNS = (
    "protocol",
    "splt_direction",
    "splt_ps",
    "splt_piat_ms",
    "bidirectional_packets",
)


def unpack(directions, sizes, gaps, count):
    d, s, t = (
        json.loads(a) if isinstance(a, str) else a for a in (directions, sizes, gaps)
    )
    n = min(count, LIMIT)
    if n < 1 or not (n <= len(d) == len(s) == len(t) <= LIMIT):
        return "invalid", []
    if any(v != -1 for a in (d, s, t) for v in a[n:]):
        return "invalid", []
    if (
        t[0] != 0
        or any(v < 0 for v in t[:n])
        or any(v < 1 for v in s[:n])
        or any(v not in (0, 1) for v in d[:n])
    ):
        return "invalid", []
    return "ok", [
        (at, (-1 if direction else 1) * volume)
        for at, direction, volume in zip(accumulate(t[:n]), d[:n], s[:n], strict=True)
    ]


def load(path, checksum):
    import pyarrow.parquet as pq

    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != checksum:
            raise ValueError("unexpected file digest")
    source = pq.ParquetFile(path)
    for batch in source.iter_batches(batch_size=1024, columns=list(COLUMNS)):
        for row in batch.to_pylist():
            if row["protocol"] == 6:
                yield unpack(*(row[k] for k in COLUMNS[1:]))


if __name__ == "__main__":
    result = {}
    for idx, checksum in enumerate(HASHES, 1):
        key = f"session{idx}"
        path = Path(sys.argv[1]) / f"{key}_nfstream_inner_flows.parquet"
        result[key] = reduce_flows(load(path, checksum))
        print(key, result[key]["selection"], flush=True)
    Path("residential.json").write_text(json.dumps(result, indent=2) + "\n")
