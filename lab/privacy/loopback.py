"""Two real localhost QUIC connections. Only synthetic messages, no forwarding."""

import asyncio
import ctypes as c
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.quic.events import DatagramFrameReceived

from h3lab import configs


class Frame(c.Structure):
    _fields_ = [("data", c.c_ubyte * 1109), ("size", c.c_uint), ("path", c.c_uint)]


def bind(path):
    dll = c.CDLL(str(Path(path).resolve()))
    p, t, u = c.c_void_p, c.c_uint64, c.c_uint
    for name, result, args in (
        ("create_session", p, [c.c_int]),
        ("close_session", None, [p]),
        ("send_message", c.c_int, [p, p, c.c_size_t, t, p]),
        ("receive_message", c.c_int, [p, p, c.c_size_t, u, t]),
        ("next_frame", c.c_int, [p, t, p]),
        ("outstanding", u, [p]),
        ("failures", t, [p]),
    ):
        f = getattr(dll, name)
        f.argtypes = args
        f.restype = result
    return dll


def clock():
    return time.monotonic_ns() // 1000000


class Endpoint(QuicConnectionProtocol):
    def __init__(self, *args, inbox, path, **kwargs):
        super().__init__(*args, **kwargs)
        self.inbox = inbox
        self.path = path

    def quic_event_received(self, event):
        if isinstance(event, DatagramFrameReceived):
            self.inbox.append((self.path, event.data))


async def run(lib, lanes, drop, burst=2):
    cfg = configs()
    for cfig in cfg:
        cfig.alpn_protocols = ["l3ap/1"]
    peers = [{}, {}]
    inbox = [[], []]
    bodies = [bytes([i % 251]) * (1 + i * 37 % 1100) for i in range(256)]
    delivered = {}
    stats = [0, 0]
    async with AsyncExitStack() as stack:
        sessions = []
        for _ in range(2):
            s = lib.create_session(lanes == 2)
            if not s:
                raise MemoryError
            stack.callback(lib.close_session, s)
            sessions.append(s)

        def factory(side, path):
            def create(*args, **kwargs):
                p = Endpoint(*args, inbox=inbox[side], path=path, **kwargs)
                peers[side][path] = p
                return p

            return create

        for lane in range(lanes):
            server = await serve(
                "127.0.0.1", 0, configuration=cfg[1], create_protocol=factory(1, lane)
            )
            stack.callback(server.close)
            port = server._transport.get_extra_info("sockname")[1]
            await stack.enter_async_context(
                connect(
                    "127.0.0.1",
                    port,
                    configuration=cfg[0],
                    create_protocol=factory(0, lane),
                )
            )

        def emit(side, f):
            stats[side] += 1
            if (
                drop == "first_two"
                and side == 0
                and bytes(f.data[1:9]) == bytes(8)
                and lost[0] < 2
            ):
                lost[0] += 1
                return
            if drop == "path" and f.path == 1:
                return
            p = peers[side][f.path]
            p._quic.send_datagram_frame(bytes(f.data[: f.size]))
            p.transmit()

        lost = [0]
        f = Frame()
        sent = 0
        start = clock()
        while clock() - start < 10000:
            now = clock()
            for side, s in enumerate(sessions):
                for lane, b in inbox[side]:
                    if lib.receive_message(s, b, len(b), lane, now):
                        seq = int.from_bytes(b[1:9], "big")
                        if seq in delivered:
                            raise ValueError("duplicate")
                        delivered[seq] = b[9:]
                    while lib.next_frame(s, now, c.byref(f)):
                        emit(side, f)
                inbox[side].clear()
                while lib.next_frame(s, now, c.byref(f)):
                    emit(side, f)
            stop = min(sent + burst, len(bodies))
            while sent < stop and lib.send_message(
                sessions[0], bodies[sent], len(bodies[sent]), now, c.byref(f)
            ):
                emit(0, f)
                sent += 1
            if sent == len(bodies) and not lib.outstanding(sessions[0]):
                break
            await asyncio.sleep(0.001)
        else:
            raise TimeoutError("loopback")
        if delivered != dict(enumerate(bodies)) or lib.failures(sessions[0]):
            raise ValueError("incomplete exchange")
        print(
            lanes,
            drop,
            "received",
            len(delivered),
            "extra",
            stats[0] - sent,
            "ACKs",
            stats[1],
            flush=True,
        )

    return stats[0] - sent


async def main():
    lib = bind(sys.argv[1])
    burst = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    for lanes, drop in [(1, "none"), (2, "none"), (2, "first_two"), (2, "path")]:
        await asyncio.wait_for(run(lib, lanes, drop, burst), 15)


if __name__ == "__main__":
    asyncio.run(main())
