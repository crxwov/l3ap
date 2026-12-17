"""Linux-only replay inside an isolated namespace. Sends generated local bytes only."""

import concurrent.futures
import json
import random
import socket
import sys
import time

from capture import contexts, isolate, task, trace
from model import features, schedule


def audit_bytes(rows, expected):
    unique = 0
    for positive in (True, False):
        segments = sorted(
            (seq, size) for _, n, size, _, seq in rows if size and (n > 0) == positive
        )
        last = -1
        for seq, size in segments:
            unique += max(0, seq + size - max(last, seq))
            last = max(last, seq + size)
    return sum(v[2] for v in rows) - expected, unique - expected


def replay(seq, cap, client, server, audit=False):
    port = server.getsockname()[1]
    remote = client.getsockname()[1]
    expected = sum(
        len(data) + 22 * ((len(data) + 16383) // 16384) for _, _, data in seq
    )
    start = time.time_ns()
    clock = time.monotonic_ns() - seq[0][0] * 1000
    lateness = []
    for t, positive, data in seq:
        src, dst = (client, server) if positive else (server, client)
        due = clock + t * 1000
        left = due - time.monotonic_ns()
        if left > 0:
            time.sleep(left / 1e9)
        lateness.append(max(0, (time.monotonic_ns() - due) // 1000))
        src.sendall(data)
        want = len(data)
        while want:
            b = dst.recv(want)
            assert b
            want -= len(b)
    rows = trace(cap, port, remote, start, time.time_ns(), audit)
    if audit:
        return audit_bytes(rows, expected)
    packets = [(t, n) for t, n, size, _ in rows if size]
    observed = sum(size for t, n, size, _ in rows)
    if observed != expected:
        raise ArithmeticError(
            observed,
            expected,
            len(rows),
            int.from_bytes(cap.getsockopt(263, 6, 8)[4:], "little"),
        )
    return [
        features(packets),
        sum(abs(n) for t, n in packets),
        sum(lateness),
        len(seq),
        max(lateness),
    ]


def session(row, cap, listener, ctx, pool, audit):
    raw = socket.create_connection(listener.getsockname(), timeout=3)
    incoming, _ = listener.accept()
    incoming.settimeout(3)
    for s in (incoming, raw):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    f = pool.submit(ctx[1].wrap_socket, incoming, server_side=True)
    with (
        ctx[0].wrap_socket(raw, server_hostname="localhost") as client,
        f.result(timeout=4) as server,
    ):
        trace(
            cap, listener.getsockname()[1], client.getsockname()[1], 0, time.time_ns()
        )
        i = row["id"]
        data = [v for pair in task(random.Random(84021 + i), row["kind"]) for v in pair]
        assert [len(v) for v in data] == [abs(n) for _, n in row["writes"]]
        control = [(t, n > 0, v) for (t, n), v in zip(row["writes"], data)]
        sequences = {"direct": control, "repeat": control}
        for phase in ("full", "body", "data"):
            records, _, _ = schedule(row, phase)
            for name, seq in records.items():
                sequences[phase + "_" + name] = [
                    (t, n > 0, bytes(abs(n))) for t, n in seq
                ]
        order = list(sequences)
        random.Random(i + 901827).shuffle(order)
        return {
            "id": i,
            "arms": {
                name: replay(sequences[name], cap, client, server, audit)
                for name in order
            },
        }


def run_replay(rows, audit=False):
    isolate()
    ctx = contexts()
    with (
        socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as cap,
        socket.socket() as listener,
        concurrent.futures.ThreadPoolExecutor(1) as pool,
    ):
        cap.bind(("lo", 0x0800))
        cap.setsockopt(socket.SOL_SOCKET, 35, 1)
        cap.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2097152)
        cap.setblocking(False)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        for row in rows:
            for attempt in range(12):
                try:
                    output = session(row, cap, listener, ctx, pool, audit)
                    output["retries"] = attempt
                    print(
                        json.dumps(
                            list(output["arms"].values()) if audit else output,
                            separators=(",", ":"),
                        ),
                        flush=True,
                    )
                    break
                except ArithmeticError as err:
                    print(
                        "discarding incomplete group", row["id"], err, file=sys.stderr
                    )
                    if attempt == 11:
                        raise
        assert int.from_bytes(cap.getsockopt(263, 6, 8)[4:], "little") == 0
