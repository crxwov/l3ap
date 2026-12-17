"""Synthetic server processing and delay experiment. No external I/O."""

import json
import random
from hashlib import shake_128
from heapq import heappop, heappush
from math import ceil
from pathlib import Path

from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DatagramReceived, DataReceived, HeadersReceived
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted
from aioquic.quic.packet import pull_quic_header

from h3lab import configs

ARMS = ("native", "replicate", "delegate10", "delegate40", "envelope", "post")


def conditions(idx, turns):
    rng = random.Random(63289 + idx)
    return 2 * rng.randint(5, 40), [rng.randint(1, 40) for _ in range(turns)]


def simulate(
    cfg, sizes, rtt, service_ms, mode, *, access=None, segments=None, schedule=None
):
    if (
        mode not in ARMS
        or not sizes
        or len(sizes) // 2 != len(service_ms)
        or (schedule is None and len(sizes) % 2)
        or (
            schedule is not None
            and (
                len(schedule) != len(sizes) or segments is not None or mode != "native"
            )
        )
        or any(n * (-1) ** i <= 0 for i, n in enumerate(sizes))
        or rtt % 2
        or rtt < 2
    ):
        raise ValueError("invalid trial")
    lag = {"delegate10": 10, "delegate40": 40}.get(mode, 0)
    cost = 28 if mode == "envelope" else 0
    use_stream = mode == "post"
    addresses = [("client.invalid", 1000), ("service.invalid", 443)]
    client = QuicConnection(configuration=cfg[0])
    client.connect(addresses[1], now=0.0)
    initial = client.datagrams_to_send(now=0.0)
    cid = pull_quic_header(
        Buffer(data=initial[0][0]), host_cid_length=8
    ).destination_cid
    peers = [
        client,
        QuicConnection(configuration=cfg[1], original_destination_connection_id=cid),
    ]
    http = [None, None]
    clock = 0
    queue = []
    seq = 0
    events = []
    buffers = [bytearray(), bytearray()]
    headers = [0, 0]

    def enqueue(sender, wire):
        nonlocal seq
        arrival = (
            clock + rtt // 2
            if access is None
            else access.arrive(sender, clock, len(wire), rtt // 2)
        )
        heappush(queue, (arrival, seq, sender, wire))
        seq += 1
        if not sender:
            events.append((clock, len(wire) * (1 - 2 * sender)))

    for wire, _ in initial:
        enqueue(0, wire)

    def pump(done, wakeup=None):
        nonlocal clock
        for _ in range(5000):
            now = clock / 1000
            while queue and queue[0][0] <= clock:
                _, _, sender, wire = heappop(queue)
                if sender:
                    events.append((clock, -len(wire)))
                peers[1 - sender].receive_datagram(wire, addresses[sender], now=now)
            for i, q in enumerate(peers):
                timer = q.get_timer()
                if timer is not None and timer <= now:
                    q.handle_timer(now=now)
                while (ev := q.next_event()) is not None:
                    if isinstance(ev, ConnectionTerminated):
                        raise RuntimeError(ev.error_code, ev.reason_phrase)  # noqa: TRY004
                    if isinstance(ev, HandshakeCompleted):
                        http[i] = H3Connection(
                            q, enable_datagrams=True, enable_webtransport=not use_stream
                        )
                    if http[i] is None:
                        continue
                    for message in http[i].handle_event(ev):
                        if isinstance(message, HeadersReceived):
                            headers[i] += 1
                        elif isinstance(message, DatagramReceived):
                            # Only a byte charge, no routable IP packets or forwarding.
                            buffers[i].extend(message.data[cost:])
                        elif isinstance(message, DataReceived):
                            buffers[i].extend(message.data)
                for data, _ in q.datagrams_to_send(now=now):
                    enqueue(i, data)
            if done():
                return
            deadlines = [
                ceil(t * 1000) for q in peers if (t := q.get_timer()) is not None
            ]
            if queue:
                deadlines.append(queue[0][0])
            if wakeup is not None:
                deadlines.append(wakeup)
            if not deadlines or min(deadlines) > 120000:
                raise RuntimeError("no event pending")
            clock = max(clock + 1, min(deadlines))
        raise RuntimeError("event budget exceeded")

    pump(lambda: all(h and h.received_settings for h in http))
    base = [(b":scheme", b"https"), (b":authority", b"lab.invalid")]
    if not use_stream:
        http[0].send_headers(
            0,
            [(b":method", b"CONNECT"), (b":protocol", b"webtransport")]
            + base
            + [(b":path", b"/events"), (b"origin", b"https://lab.invalid")],
        )
        pump(lambda: headers[1])
        http[1].send_headers(0, [(b":status", b"200")])
        pump(lambda: headers[0])
    ready = clock
    verified = 0
    request = None
    for j, n in enumerate(sizes):
        src = j % 2
        if not src:
            data = shake_128(str(j).encode()).digest(n)
        else:
            wake = clock + service_ms[j // 2] + lag
            pump(lambda wake=wake: clock >= wake, wake)
            # Same deterministic task in all arms. The remote hop is simulated by lag only.
            if request is None:
                raise RuntimeError("response without a request")
            data = shake_128(request).digest(-n)
        if use_stream:
            sid = 4 * (j // 2)
            fields = (
                [(b":status", b"200")]
                if src
                else [(b":method", b"POST")] + base + [(b":path", b"/")]
            )
            http[src].send_headers(sid, fields)
            http[src].send_data(sid, data, end_stream=True)
        else:
            blocks = segments[j] if segments is not None else (len(data),)
            releases = (
                schedule[j]
                if schedule is not None
                else [(0, amount) for amount in blocks]
            )
            if sum(amount for _, amount in releases) != len(data):
                raise ValueError("invalid accounting boundaries")
            offset = 0
            origin = clock
            previous = 0
            for elapsed, amount in releases:
                if elapsed < previous or amount < 1:
                    raise ValueError("invalid release")
                previous = elapsed
                wake = origin + elapsed
                if wake > clock:
                    pump(lambda wake=wake: clock >= wake, wake)
                end = offset + amount
                for pos in range(offset, end, 1100 - cost):
                    http[src].send_datagram(
                        0, bytes(cost) + data[pos : min(end, pos + 1100 - cost)]
                    )
                offset = end
        received = buffers[1 - src]
        pump(lambda received=received, data=data: len(received) >= len(data))
        if data != received:
            raise ValueError("payload mismatch")
        if not src:
            request = bytes(received)
        verified += len(received)
        received.clear()
    return {"events": events, "completion": clock, "ready": ready, "bytes": verified}


def collect():
    inputs = list(
        map(json.loads, Path("../external/inputs.jsonl").read_text().splitlines())
    )[1200:3200]
    rng = random.Random(317)
    with Path("service.jsonl").open("w") as out:
        for i, (idx, kind, sizes) in enumerate(inputs):
            assert idx == 1200 + i
            rtt, compute = conditions(idx, len(sizes) // 2)
            cfg = configs()
            row = {
                arm: simulate(cfg, sizes, rtt, compute, arm)
                for arm in rng.sample(ARMS, len(ARMS))
            }
            if not all(r["bytes"] == sum(map(abs, sizes)) for r in row.values()):
                raise ValueError("trial incomplete")
            print(json.dumps([idx, kind, row], separators=(",", ":")), file=out)
            if (i + 1) % 200 == 0:
                print(i + 1, flush=True)


if __name__ == "__main__":
    collect()
