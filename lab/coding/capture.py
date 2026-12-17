"""Only run inside a fresh isolated Linux user/network namespace. Output metadata only."""

import concurrent.futures
import datetime as dt
import itertools
import json
import os
import random
import socket
import ssl
import struct
import subprocess
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def isolate():
    if not __debug__ or os.readlink("/proc/self/ns/net") == os.environ["PARENT_NET"]:
        raise RuntimeError("Fresh network namespace and assertions required")
    if socket.if_nameindex() != [(1, "lo")] or "DOWN" not in subprocess.check_output(
        ["ip", "-brief", "link", "show", "lo"], text=True
    ):
        raise RuntimeError("Expected only an unused loopback adapter")
    subprocess.run(["ip", "link", "set", "lo", "mtu", "1500", "up"], check=True)
    subprocess.run(
        ["ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off"],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def contexts():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.num_tickets = 0
    fd = os.memfd_create("temporary-local-tls")
    try:
        os.write(
            fd,
            cert
            + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        server.load_cert_chain("/proc/self/fd/" + str(fd))
    finally:
        os.close(fd)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=cert.decode())
    for ctx in (server, client):
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["http/1.1"])
    return client, server


def trace(cap, port, remote, start, end, audit=False):
    rows = []
    while True:
        try:
            pkt, ancillary, _flags, addr = cap.recvmsg(2048, 128)
        except BlockingIOError:
            break
        if addr[2] == socket.PACKET_OUTGOING or pkt[9] != 6:
            continue
        off = (pkt[0] & 15) * 4
        a, b = struct.unpack_from("!HH", pkt, off)
        if {a, b} != {port, remote}:
            continue
        total = struct.unpack_from("!H", pkt, 2)[0]
        assert total == len(pkt) <= 1500
        size = total - off - (pkt[off + 12] >> 4) * 4
        sec, nsec = struct.unpack("ll", ancillary[0][2])
        t = sec * 1000000000 + nsec
        item = [
            (t - start) // 1000,
            total if b == port else -total,
            size,
            int(start <= t < end),
        ]
        if audit:
            item.append(struct.unpack_from("!I", pkt, off + 4)[0])
        rows.append(item)
    return rows


def task(r, kind):
    for i in range(r.randint(2, 7)):
        upload, download = {
            "page": (0, int(10 ** r.uniform(2.4, 4.55))),
            "api": (r.randint(5, 1500), r.randint(25, 2600)),
            "upload": (r.randint(3500, 35000), r.randint(40, 700)),
            "media": (0, r.randint(12000, 43000)),
            "mix": (r.randint(10, 6000), r.randint(50, 23000)),
        }[kind]
        header = (
            ("POST" if upload else "GET")
            + " /item/"
            + str(i)
            + " HTTP/1.1\r\nHost: localhost\r\n"
        )
        request = (
            header
            + "Accept: */*\r\nX-Test: "
            + "a" * r.randint(5, 640)
            + "\r\nContent-Length: "
            + str(upload)
            + "\r\n\r\n"
        )
        response = (
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
            + str(download)
            + "\r\n\r\n"
        )
        yield (
            request.encode() + r.randbytes(upload),
            response.encode() + r.randbytes(download),
        )


def one(i, cap, listener, ctx, thread):
    r = random.Random(84021 + i)
    kind = ["page", "api", "upload", "media", "mix"][i % 5]
    messages = list(task(r, kind))
    address = listener.getsockname()
    raw = socket.create_connection(address, timeout=3)
    remote = raw.getsockname()[1]
    incoming, _ = listener.accept()
    incoming.settimeout(3)
    for s in (incoming, raw):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    f = thread.submit(ctx[1].wrap_socket, incoming, server_side=True)
    writes = []
    with (
        ctx[0].wrap_socket(raw, server_hostname="localhost") as client,
        f.result(timeout=4) as server,
    ):
        assert client.selected_alpn_protocol() == "http/1.1"
        start = time.time_ns()
        for request, response in messages:
            for sign, src, dst, data in [
                (1, client, server, request),
                (-1, server, client, response),
            ]:
                time.sleep(r.uniform(0.00005, 0.00055))
                start_write = (time.time_ns() - start) // 1000
                src.sendall(data)
                writes.append([start_write, sign * len(data)])
                read = bytearray()
                while len(read) < len(data):
                    chunk = dst.recv(len(data) - len(read))
                    assert chunk
                    read.extend(chunk)
                assert read == data
        end = time.time_ns()
        close = thread.submit(server.unwrap)
        client.unwrap().close()
        close.result(timeout=4).close()
    rows = trace(cap, address[1], remote, start, end)
    expected = sum(abs(n) + 22 * ((abs(n) + 16383) // 16384) for t, n in writes)
    observed = sum(size for _, _, size, app in rows if app)
    if observed!=expected: raise ArithmeticError(i,observed,expected)
    assert rows[0][1] > 0 and rows[0][2] == 0 and rows[0][0] < 0
    assert all(x[0] <= y[0] for x, y in itertools.pairwise(rows))
    return {"id": i, "kind": kind, "writes": writes, "packets": rows}


def main(count):
    isolate()
    ctx = contexts()
    with (
        socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as cap,
        socket.socket() as listener,
        concurrent.futures.ThreadPoolExecutor(1) as th,
    ):
        cap.bind(("lo", 0x0800))
        cap.setsockopt(socket.SOL_SOCKET, 35, 1)
        cap.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2097152)
        cap.setblocking(False)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        for i in range(count):
            for attempt in range(5):
                try:
                    record=one(i,cap,listener,ctx,th)
                    print(json.dumps(record,separators=(",",":")))
                    break
                except ArithmeticError as err:
                    print(err,file=__import__("sys").stderr)
                    if attempt==4:raise
        assert struct.unpack("II", cap.getsockopt(263, 6, 8))[1] == 0
