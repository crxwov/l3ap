"""Fresh test data. Requires the isolated Linux lab host, only for optional recollection."""

from pathlib import Path
import concurrent.futures
import json
import subprocess
import sys


def collect(mtu):
    src = (
        Path("capture.py")
        .read_text()
        .replace('"mtu", "1500"', f'"mtu", "{mtu}"')
        .replace("84021 + i", "291825 + i")
    )
    assert str(mtu) in src and "291825 + i" in src
    host = sys.argv[1]
    if host.startswith("-"):
        raise ValueError("invalid alias")
    path = Path(f"mtu-{mtu}.jsonl")
    if path.exists():
        raise FileExistsError(path)
    command = "env PARENT_NET=$(readlink /proc/self/ns/net) timeout 175 unshare -Urn python3 -"
    data = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", host, command],
        input=(src + "\nmain(1200)\n").encode(),
        stdout=subprocess.PIPE,
        timeout=185,
        check=True,
    ).stdout
    rows = list(map(json.loads, data.splitlines()))
    assert [r["id"] for r in rows] == list(range(1200))
    assert max(abs(p[1]) for r in rows for p in r["packets"]) == mtu
    path.write_bytes(data)
    print(mtu, len(rows))


if __name__ == "__main__":
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(collect, [1280, 1360, 1420]))
