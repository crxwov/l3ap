"""Optional fresh collection on an authorized Linux test laptop. Never contacts VPN endpoints."""

import argparse
import base64
import concurrent.futures
import json
import subprocess
import zlib
from pathlib import Path


def remote(host, source, output):
    if not host or host.startswith("-"):
        raise ValueError("Expected an SSH alias")
    command = "env PARENT_NET=$(readlink /proc/self/ns/net) timeout 720 unshare -Urn python3 -"
    with output.open("xb") as out:
        subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "ServerAliveInterval=10",
                "-o",
                "ServerAliveCountMax=3",
                host,
                command,
            ],
            input=source.encode(),
            stdout=out,
            timeout=745,
            check=True,
        )


def source_for_replay(base, rows, audit):
    model = Path("model.py").read_text(encoding="utf-8")
    replay = "\n".join(
        line
        for line in Path("replay.py").read_text(encoding="utf-8").splitlines()
        if not line.startswith(("from capture import", "from model import"))
    )
    code = base + "\n" + model + "\n" + replay + "\nimport base64,zlib\n"
    payload = base64.b64encode(zlib.compress(("\n".join(rows)).encode()))
    source = (
        code
        + f"rows=zlib.decompress(base64.b64decode({payload!r}))\nrun_replay(map(json.loads,rows.splitlines()),audit={audit!r})\n"
    )
    compile(source, "isolated-replay", "exec")
    return source


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host")
    parser.add_argument(
        "action", choices=["pilot", "capture", "replay", "check", "audit"]
    )
    parser.add_argument("--workers", type=int, choices=[1, 2, 3, 4], default=4)
    opt = parser.parse_args()
    base = Path("capture.py").read_text(encoding="utf-8")
    if opt.action in ("pilot", "capture"):
        n = 12 if opt.action == "pilot" else 4800
        target = Path("pilot.jsonl" if n == 12 else "sessions.jsonl")
        remote(opt.host, base + f"\nmain({n})\n", target)
        return
    small = opt.action == "check"
    trace = "pilot" if small else "sessions"
    rows = Path(trace + ".jsonl").read_text().splitlines()
    assert len(rows) == (12 if small else 4800)
    if opt.action == "audit":
        remote(opt.host, source_for_replay(base, rows[:160], True), Path("audit.jsonl"))
        return

    def worker(k):
        indices = range(k, len(rows), opt.workers)
        part = Path(f"validated_{trace}_{k}.part")
        remote(
            opt.host, source_for_replay(base, [rows[i] for i in indices], False), part
        )
        items = part.read_text().splitlines()
        assert [json.loads(v)["id"] for v in items] == list(indices)
        return items

    target = Path("native_" + trace + ".jsonl")
    if target.exists():
        raise FileExistsError(target)
    with concurrent.futures.ThreadPoolExecutor(opt.workers) as pool:
        parts = list(pool.map(worker, range(opt.workers)))
    with target.open("x") as f:
        for i in range(len(rows)):
            print(parts[i % opt.workers][i // opt.workers], file=f)


if __name__ == "__main__":
    main()
