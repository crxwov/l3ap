"""L3AP/0 in-memory QUIC DATAGRAM proof of concept. No sockets or IP forwarding."""

from heapq import heappop, heappush
from itertools import count

from aioquic.buffer import Buffer
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import (
    ConnectionTerminated,
    DatagramFrameReceived,
    HandshakeCompleted,
)
from aioquic.quic.packet import pull_quic_header

from h3lab import configs

ADDR = (("client.invalid", 1000), ("lab.invalid", 443))


def encode(seq, data):
    if not 1 <= len(data) <= 1100:
        raise ValueError("invalid body")
    return seq.to_bytes(8, "big") + data


class Receiver:
    def __init__(self):
        self.high = -1
        self.seen = set()
        self.output = {}  # Test sink only.

    def accept(self, frame):
        if not 9 <= len(frame) <= 1108:
            raise ValueError("invalid data")
        seq = int.from_bytes(frame[:8], "big")
        self.high = max(self.high, seq)
        if seq <= self.high - 64:
            return None
        self.seen = {v for v in self.seen if v > self.high - 64}
        if seq not in self.seen:
            self.seen.add(seq)
            self.output[seq] = frame[8:]
        return frame[:8]


def connect():
    cfg = configs()
    for c in cfg:
        c.alpn_protocols = ["l3ap/0"]
    client = QuicConnection(configuration=cfg[0])
    client.connect(ADDR[1], now=0)
    initial = client.datagrams_to_send(now=0)
    cid = pull_quic_header(
        Buffer(data=initial[0][0]), host_cid_length=8
    ).destination_cid
    server = QuicConnection(
        configuration=cfg[1], original_destination_connection_id=cid
    )
    for data, _ in initial:
        server.receive_datagram(data, ADDR[0], now=0)
    peers = (client, server)
    ready = set()
    for _ in range(12):
        for i, p in enumerate(peers):
            while (event := p.next_event()) is not None:
                if (
                    isinstance(event, HandshakeCompleted)
                    and event.alpn_protocol == "l3ap/0"
                ):
                    ready.add(i)
            for data, _ in p.datagrams_to_send(now=0):
                peers[1 - i].receive_datagram(data, ADDR[i], now=0)
    if len(ready) != 2:
        raise RuntimeError("handshake")
    return peers


def trial(delays, hedge, native=None):
    """Two established paths. Delays are virtual one-way ms; None drops all traffic."""
    lanes = [connect(), connect()]
    sink = native or Receiver()
    pack = native.encode if native else encode
    bodies = {n: bytes([n]) * 100 for n in range(12)}
    pending = set(bodies)
    for seq, data in bodies.items():
        lane = native.lib.l3_sent(native.tx, seq, 0) if native else seq % 2
        if lane < 0:
            raise ValueError("bad sequence")
        lanes[lane][0].send_datagram_frame(pack(seq, data))
    queue = []
    order = count()
    copies = 0
    last = None
    for ms in range(301):
        now = ms / 1000
        while queue and queue[0][0] <= ms:
            _, _, lane, side, data = heappop(queue)
            lanes[lane][1 - side].receive_datagram(data, ADDR[side], now=now)
        for peers in lanes:
            for side, p in enumerate(peers):
                if (timer := p.get_timer()) is not None and timer <= now:
                    p.handle_timer(now=now)
                while (ev := p.next_event()) is not None:
                    if isinstance(ev, ConnectionTerminated):
                        raise ConnectionError(ev.reason_phrase)
                    if not isinstance(ev, DatagramFrameReceived):
                        continue
                    if side:
                        before = len(sink.output)
                        receipt = sink.accept(ev.data)
                        if len(sink.output) > before:
                            last = ms
                        if receipt is not None:
                            p.send_datagram_frame(receipt)
                    elif len(ev.data) == 8:
                        seq = int.from_bytes(ev.data, "big")
                        if native:
                            native.lib.l3_ack(native.tx, seq)
                        else:
                            pending.discard(seq)
                    else:
                        raise ValueError("invalid receipt")
        if hedge and ms == 25:
            for seq in sorted(pending):
                lane = (
                    native.lib.l3_retry(native.tx, seq, ms) if native else 1 - seq % 2
                )
                if lane < 0:
                    continue
                lanes[lane][0].send_datagram_frame(pack(seq, bodies[seq]))
                copies += 1
        for lane, peers in enumerate(lanes):
            for side, p in enumerate(peers):
                for data, _ in p.datagrams_to_send(now=now):
                    if delays[lane] is not None:
                        heappush(
                            queue, (ms + delays[lane], next(order), lane, side, data)
                        )
    if any(bodies[k] != v for k, v in sink.output.items()):
        raise RuntimeError("delivery mismatch")
    return {
        "received": len(sink.output),
        "copies": copies,
        "last_ms": last if sink.output == bodies else None,
    }


if __name__ == "__main__":
    for pair in ((10, 10), (10, 90), (10, None), (40, 40)):
        for mode in (False, True):
            print(pair, mode, trial(pair, mode))
