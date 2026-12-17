"""Paired TLS records generated in memory. No network endpoints."""

import ssl
from datetime import datetime, timedelta, timezone
from tempfile import NamedTemporaryFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived


def context(use_rsa):
    key = (
        rsa.generate_private_key(65537, 2048)
        if use_rsa
        else ec.generate_private_key(ec.SECP256R1())
    )
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "lab.invalid")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .serial_number(100)
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("lab.invalid")]), False
        )
        .sign(key, hashes.SHA256())
        .public_bytes(ser.Encoding.PEM)
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=cert.decode())
    with NamedTemporaryFile(dir=".", suffix=".pem", delete_on_close=False) as pem:
        pem.write(
            cert
            + key.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
            )
        )
        pem.close()
        server.load_cert_chain(pem.name)
    for c in (client, server):
        c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1_3
    return client, server


def records(data):
    sizes = []
    pos = 0
    while pos < len(data):
        size = 5 + int.from_bytes(data[pos + 3 : pos + 5], "big")
        pos += size
        if pos > len(data):
            raise ValueError("truncated record")
        sizes.append(size)
    return sizes


def channel(contexts, alpn):
    streams = []
    for i, c in enumerate(contexts):
        c.set_alpn_protocols([alpn])
        inp, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = c.wrap_bio(
            inp, out, server_side=bool(i), server_hostname=None if i else "lab.invalid"
        )
        streams.append((obj, inp, out))
    trace = []
    done = set()
    for _ in range(8):
        for i, (obj, inp, out) in enumerate(streams):
            if i in done:
                continue
            try:
                obj.do_handshake()
                done.add(i)
            except ssl.SSLWantReadError:
                pass
            if out.pending:
                blob = out.read()
                streams[1 - i][1].write(blob)
                trace.append((1 - 2 * i, blob))
        if len(done) == 2:
            assert all(o.selected_alpn_protocol() == alpn for o, _, _ in streams)
            return streams, trace
    raise RuntimeError("handshake failed")


def transmit(streams, messages):
    for sign, data in messages:
        i = int(sign < 0)
        sender, _, out = streams[i]
        receiver, inp, _ = streams[1 - i]
        assert sender.write(data) == len(data)
        wire = out.read()
        inp.write(wire)
        plain = bytearray()
        while len(plain) < len(data):
            plain.extend(receiver.read(16384))
        assert plain == data
        yield sign, wire


def exchange(ctx, msgs):
    streams, trace = channel(ctx, "http/1.1")
    return trace + list(transmit(streams, msgs))


def h2_messages(sizes):
    peers = [H2Connection(config=H2Configuration(client_side=x)) for x in (True, False)]
    result = []

    def drain():
        for _ in range(10):
            changed = False
            for i, p in enumerate(peers):
                wire = p.data_to_send()
                if wire:
                    changed = True
                    result.append((1 - 2 * i, wire))
                    other = peers[1 - i]
                    for event in other.receive_data(wire):
                        if isinstance(event, DataReceived):
                            other.acknowledge_received_data(
                                event.flow_controlled_length, event.stream_id
                            )
            if not changed:
                return
        raise RuntimeError("HTTP/2 stalled")

    for p in peers:
        p.initiate_connection()
    drain()
    for j, n in enumerate(sizes):
        sid = 2 * (j // 2) + 1
        peer = peers[j % 2]
        hdr = (
            [(":status", "200")]
            if j % 2
            else [
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "lab.invalid"),
                (":path", "/"),
            ]
        )
        peer.send_headers(sid, hdr)
        left = abs(n)
        while left:
            chunk = min(
                left, peer.max_outbound_frame_size, peer.local_flow_control_window(sid)
            )
            if not chunk:
                raise RuntimeError("no credit")
            left -= chunk
            peer.send_data(sid, bytes(chunk), end_stream=not left)
            if left and not peer.local_flow_control_window(sid):
                drain()
        drain()
    return result
