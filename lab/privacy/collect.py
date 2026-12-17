"""Only virtual I/O. Use the same input tasks, without files containing user traffic."""

import json
import random
from pathlib import Path

from h3lab import configs, run

MODES = ("post", "get", "split", "app", "proxy")


def collect(path, limit=1200):
    inputs = list(
        map(json.loads, Path("../external/inputs.jsonl").read_text().splitlines())
    )[:limit]
    assert [r[0] for r in inputs] == list(range(limit))
    rng = random.Random(631)
    with path.open("w") as out:
        for index, kind, sizes in inputs:
            # One ephemeral certificate for all arms of a task, new one for the next task.
            cfg = configs()
            bag = {}
            for mode in rng.sample(MODES, len(MODES)):
                record = run(cfg, sizes, mode)
                assert record["verified"] == sum(
                    abs(n) for n in sizes if mode != "get" or n < 0
                )
                wire = record["wire"]
                assert all(0 < abs(n) <= 1200 for n in wire)
                bag[mode] = [
                    wire,
                    len(wire) - len(record["post"]),
                    len(wire) - len(record["payload"]),
                ]
            print(json.dumps([index, kind, bag], separators=(",", ":")), file=out)
            if (index + 1) % 200 == 0:
                print(index + 1, "pairs per control", flush=True)


if __name__ == "__main__":
    collect(Path("observations.jsonl"))
