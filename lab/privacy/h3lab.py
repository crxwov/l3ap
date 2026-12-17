"""Paired offline HTTP/3 exchanges, no sockets or forwarding."""

from datetime import UTC, datetime, timedelta

from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DatagramReceived, DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted
from aioquic.quic.packet import pull_quic_header
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def configs():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "lab.invalid")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(42)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("lab.invalid")]), False
        )
        .sign(key, hashes.SHA256())
    )
    opts = {"alpn_protocols": ["h3"], "max_datagram_frame_size": 65536}
    return (
        QuicConfiguration(
            is_client=True,
            server_name="lab.invalid",
            cadata=cert.public_bytes(serialization.Encoding.PEM),
            **opts,
        ),
        QuicConfiguration(is_client=False, certificate=cert, private_key=key, **opts),
    )


def run(cfg, sizes, control):
    if control not in ("proxy", "app", "post", "get", "split"):
        raise ValueError("unknown control")
    datagrams = control in ("proxy", "app")
    app = control == "app"
    verified = 0
    addresses = [("client.invalid", 1000), ("server.invalid", 443)]
    client = QuicConnection(configuration=cfg[0])
    client.connect(addresses[1], now=0.0)
    initial = client.datagrams_to_send(now=0.0)
    cid = pull_quic_header(
        Buffer(data=initial[0][0]), host_cid_length=8
    ).destination_cid
    server = QuicConnection(
        configuration=cfg[1], original_destination_connection_id=cid
    )
    for data, _ in initial:
        server.receive_datagram(data, addresses[0], now=0.0)
    peers = [client, server]
    http = [None, None]
    trace = [len(data) for data, _ in initial]
    received = [bytearray(), bytearray()]
    headers = [0, 0]
    clock = 0.0

    def pump(done):
        nonlocal clock
        for _ in range(1000):
            clock += 0.001
            for i, q in enumerate(peers):
                timer = q.get_timer()
                if timer is not None and timer <= clock:
                    q.handle_timer(now=clock)
                while (ev := q.next_event()) is not None:
                    if isinstance(ev, ConnectionTerminated):
                        raise RuntimeError(ev.error_code, ev.reason_phrase)  # noqa: TRY004
                    if isinstance(ev, HandshakeCompleted):
                        http[i] = H3Connection(
                            q, enable_datagrams=True, enable_webtransport=app
                        )
                    if http[i]:
                        for msg in http[i].handle_event(ev):
                            if isinstance(msg, HeadersReceived):
                                headers[i] += 1
                            elif isinstance(msg, DataReceived):
                                received[i].extend(msg.data)
                            elif isinstance(msg, DatagramReceived):
                                if app:
                                    received[i].extend(msg.data)
                                else:
                                    assert msg.data[0] == 0
                                    received[i].extend(msg.data[1:])
                for wire, _ in q.datagrams_to_send(now=clock):
                    trace.append((1 - 2 * i) * len(wire))
                    peers[1 - i].receive_datagram(wire, addresses[i], now=clock)
            if done():
                return
        raise RuntimeError("exchange stalled")

    pump(lambda: all(h and h.received_settings for h in http))
    start = len(trace)
    base = [(b":scheme", b"https"), (b":authority", b"lab.invalid")]
    response = [(b":status", b"200")]
    if datagrams:
        # Application control only exercises an extended CONNECT exchange and DATAGRAM events.
        # No browser, forwarding, or complete WebTransport session management.
        if app:
            request = (
                [(b":method", b"CONNECT"), (b":protocol", b"webtransport")]
                + base
                + [(b":path", b"/events"), (b"origin", b"https://lab.invalid")]
            )
            reply = response
        else:
            request = (
                [(b":method", b"CONNECT"), (b":protocol", b"connect-udp")]
                + base
                + [
                    (b":path", b"/.well-known/masque/udp/target.invalid/443/"),
                    (b"capsule-protocol", b"?1"),
                ]
            )
            reply = response + [(b"capsule-protocol", b"?1")]
        http[0].send_headers(0, request)
        pump(lambda: headers[1])
        http[1].send_headers(0, reply)
        pump(lambda: headers[0])
    body = len(trace)
    for j, n in enumerate(sizes):
        i = int(n < 0)
        data = bytes([j + 1]) * abs(n)
        if datagrams:
            for pos in range(0, len(data), 1100):
                http[i].send_datagram(
                    0, (b"" if app else bytes(1)) + data[pos : pos + 1100]
                )
        else:
            sid = 4 * (j // 2)
            if control == "get" and i == 0:
                http[i].send_headers(
                    sid,
                    [(b":method", b"GET")] + base + [(b":path", b"/")],
                    end_stream=True,
                )
                pump(lambda seq=j // 2: headers[1] > seq)
                continue
            http[i].send_headers(
                sid,
                response if i else [(b":method", b"POST")] + base + [(b":path", b"/")],
            )
            if control == "split":
                pump(lambda receiver=1 - i, seq=j // 2: headers[receiver] > seq)
            http[i].send_data(sid, data, end_stream=True)
        pump(lambda receiver=1 - i, data=data: len(received[receiver]) >= len(data))
        assert received[1 - i] == data
        verified += len(received[1 - i])
        received[1 - i].clear()
    return {
        "wire": trace,
        "post": trace[start:],
        "payload": trace[body:],
        "verified": verified,
    }
