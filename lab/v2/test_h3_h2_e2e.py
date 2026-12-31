"""Real-socket E2E + RFC 9001 Initial audit + active-probing + 16KB freeze migration tests for l3ap/2."""

import asyncio
import ctypes as c
import hashlib
import os
import sys
import tempfile
import unittest
from contextlib import AsyncExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from test_lab_bridge_abi import LabBridgeAbiTest  # Include local ABI checks in the CI suite.

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "transport"))

from aioquic.asyncio import connect, serve
from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.packet import pull_quic_header
from aioquic.tls import pull_client_hello
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from l3ap_bridge import (
    EV_IP_PACKET,
    EV_STREAM_DATA,
    EV_UDP_DATAGRAM,
    LANE_H2_TCP,
    LANE_H3_UDP,
    PSK_LEN,
    SID_LEN,
    EventC,
    Frame,
    LaneStatsC,
    bind,
    frame_bytes,
    issue_cookie,
    rand_bytes,
)
from l3ap_node import (
    H2ClientProtocol,
    H2ServerProtocol,
    H3ClientProtocol,
    H3ServerProtocol,
    ServerState,
    _header_dict,
    make_tls_client_ctx,
    make_tls_server_ctx,
    now_ms,
    now_sec,
)

LIB_PATH = os.environ.get("L3AP_LIB", r"E:\projects\_scratch\l3ap-v2-build\lab_bridge.dll")
TUNNEL_PATH = "/api/v1/sync"
DECOY_PAGES = {
    "/": (200, "text/html; charset=utf-8", b"<!doctype html><html><body><h1>status ok</h1></body></html>"),
    "/robots.txt": (200, "text/plain; charset=utf-8", b"User-agent: *\nDisallow: /private/\n"),
}
DECOY_404 = (404, "text/html; charset=utf-8", b"<!doctype html><html><body>404 not found</body></html>")


def make_test_certs(tmpdir):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "cdn.example.invalid")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(101)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("cdn.example.invalid")]), False)
        .sign(key, hashes.SHA256())
    )
    cert_p = Path(tmpdir) / "cert.pem"
    key_p = Path(tmpdir) / "key.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_p, key_p


async def start_decoy_origin():
    async def handle(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            first = head.split(b"\r\n", 1)[0].decode("latin1")
            parts = first.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            code, ctype, body = DECOY_PAGES.get(path, DECOY_404)
            reason = "OK" if code == 200 else "Not Found"
            resp = (
                f"HTTP/1.1 {code} {reason}\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Cache-Control: no-store\r\n"
                f"Server: nginx\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("latin1") + body
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def decrypt_initial_hello(flight):
    hello = bytearray()
    for wire in flight:
        pkt = Buffer(data=wire)
        hdr = pull_quic_header(pkt, host_cid_length=8)
        keys = CryptoPair()
        keys.setup_initial(hdr.destination_cid, False, hdr.version)
        _, payload, _ = keys.decrypt_packet(wire[: hdr.packet_length], pkt.tell(), 0)
        frames = Buffer(data=payload)
        while not frames.eof():
            ftype = frames.pull_uint_var()
            if ftype == 0:
                continue  # PADDING
            if ftype == 6:
                off = frames.pull_uint_var()
                length = frames.pull_uint_var()
                chunk = frames.pull_bytes(length)
                if off == len(hello):
                    hello.extend(chunk)
                continue
            break
    return pull_client_hello(Buffer(data=bytes(hello))), bytes(hello)


class L3apV2E2ETest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.lib = bind(LIB_PATH)

    def test_01_quic_initial_hides_l3ap_and_exposes_only_h3(self):
        with tempfile.TemporaryDirectory() as td:
            cert_p, key_p = make_test_certs(td)
            cfg = QuicConfiguration(
                is_client=True,
                server_name="cdn.example.invalid",
                alpn_protocols=["h3"],
                cadata=cert_p.read_bytes(),
                max_datagram_frame_size=65536,
            )
            captured = []
            orig_send = QuicConnection.datagrams_to_send

            def record(peer, now):
                dgrams = orig_send(peer, now=now)
                if not captured and dgrams:
                    captured.extend(d for d, _ in dgrams)
                return dgrams

            with patch.object(QuicConnection, "datagrams_to_send", record):
                q = QuicConnection(configuration=cfg)
                q.connect(("127.0.0.1", 443), now=0.0)
                q.datagrams_to_send(now=0.0)

            self.assertTrue(captured)
            ch, raw_hello = decrypt_initial_hello(captured)
            self.assertEqual(ch.alpn_protocols, ["h3"])
            self.assertEqual(ch.server_name, "cdn.example.invalid")
            self.assertNotIn(b"l3ap", raw_hello.lower())
            for wire in captured:
                self.assertNotIn(b"l3ap", wire.lower())
            print(
                f"INITIAL_AUDIT alpn={ch.alpn_protocols} sni={ch.server_name} "
                f"dgram_sizes={[len(w) for w in captured]} ciphers={len(ch.cipher_suites)}"
            )

    async def test_02_decoy_active_probes_and_16k_freeze_migration(self):
        with tempfile.TemporaryDirectory() as td:
            cert_p, key_p = make_test_certs(td)
            decoy_srv, decoy_port = await start_decoy_origin()
            psk = rand_bytes(self.lib, PSK_LEN)
            sid = rand_bytes(self.lib, SID_LEN)
            server_received_stream = bytearray()
            server_received_udp = []
            server_received_ip = []

            def on_srv_event(st, _sid, ev, data):
                if ev.kind == EV_STREAM_DATA and ev.id == 1:
                    server_received_stream.extend(data)
                elif ev.kind == EV_UDP_DATAGRAM:
                    server_received_udp.append((ev.id, data))
                elif ev.kind == EV_IP_PACKET:
                    server_received_ip.append(data)

            state = ServerState(self.lib, psk, TUNNEL_PATH, "127.0.0.1", decoy_port, on_event=on_srv_event)
            q_srv_cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"], max_datagram_frame_size=65536)
            q_srv_cfg.load_cert_chain(str(cert_p), str(key_p))
            q_cli_cfg = QuicConfiguration(
                is_client=True,
                server_name="cdn.example.invalid",
                alpn_protocols=["h3"],
                cadata=cert_p.read_bytes(),
                max_datagram_frame_size=65536,
            )

            async with AsyncExitStack() as stack:
                stack.callback(decoy_srv.close)
                stack.callback(state.close)
                h3_srv = await serve(
                    "127.0.0.1",
                    0,
                    configuration=q_srv_cfg,
                    create_protocol=lambda *a, **kw: H3ServerProtocol(*a, state=state, **kw),
                )
                stack.callback(h3_srv.close)
                h3_port = h3_srv._transport.get_extra_info("sockname")[1]

                loop = asyncio.get_running_loop()
                h2_srv = await loop.create_server(
                    lambda: H2ServerProtocol(state),
                    "127.0.0.1",
                    0,
                    ssl=make_tls_server_ctx(cert_p, key_p),
                )
                stack.callback(h2_srv.close)
                h2_port = h2_srv.sockets[0].getsockname()[1]

                client_sess = self.lib.l3ap2_session_create()
                stack.callback(self.lib.l3ap2_session_close, client_sess)
                self.lib.l3ap2_session_init_auth(client_sess, psk, sid, 0)

                cli_inbox = []
                h3_cli = await stack.enter_async_context(
                    connect(
                        "127.0.0.1",
                        h3_port,
                        configuration=q_cli_cfg,
                        create_protocol=lambda *a, **kw: H3ClientProtocol(
                            *a, on_dgram=lambda d: cli_inbox.append((0, d)), **kw
                        ),
                    )
                )
                _, h2_cli = await loop.create_connection(
                    lambda: H2ClientProtocol(on_dgram=lambda d: cli_inbox.append((1, d))),
                    "127.0.0.1",
                    h2_port,
                    ssl=make_tls_client_ctx(ca_path=cert_p, server_name="cdn.example.invalid"),
                    server_hostname="cdn.example.invalid",
                )
                stack.callback(h2_cli.transport.close)
                await asyncio.wait_for(h2_cli.connected.wait(), 5)

                # --- Active probing audit on BOTH h3 and h2 ---
                valid_c0 = issue_cookie(self.lib, psk, sid, 0, 1, now_sec())
                valid_c0_bytes = valid_c0.encode("ascii")
                base_h3 = [(b":scheme", b"https"), (b":authority", b"cdn.example.invalid")]

                # 1. GET / matches real origin byte-for-byte
                s_root = h3_cli.request_raw([(b":method", b"GET"), (b":path", b"/")] + base_h3)
                await asyncio.wait_for(h3_cli.resp_done[s_root].wait(), 5)
                self.assertEqual(_header_dict(h3_cli.resp_headers[s_root])[b":status"], b"200")
                self.assertEqual(bytes(h3_cli.resp_body[s_root]), DECOY_PAGES["/"][2])

                # 2. All bad probes on tunnel path return IDENTICAL 404 body as origin
                probes_h3 = [
                    base_h3 + [(b":method", b"GET"), (b":path", TUNNEL_PATH.encode())],
                    base_h3 + [(b":method", b"GET"), (b":path", TUNNEL_PATH.encode()), (b"cookie", valid_c0_bytes)],
                    base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", TUNNEL_PATH.encode())],
                    base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", TUNNEL_PATH.encode()), (b"cookie", b"__Host-sid=invalid")],
                ]
                orphan_cookie = issue_cookie(self.lib, psk, sid, 1, 1, now_sec()).encode("ascii")
                probes_h3.append(
                    base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", TUNNEL_PATH.encode()), (b"cookie", orphan_cookie)]
                )
                for ph in probes_h3:
                    ps = h3_cli.request_raw(ph)
                    await asyncio.wait_for(h3_cli.resp_done[ps].wait(), 5)
                    self.assertEqual(_header_dict(h3_cli.resp_headers[ps])[b":status"], b"404")
                    self.assertEqual(bytes(h3_cli.resp_body[ps]), DECOY_404[2])

                # h2 active probe check too
                h2_probe = h2_cli.request_raw(
                    [(":method", "GET"), (":scheme", "https"), (":authority", "cdn.example.invalid"), (":path", "/robots.txt")]
                )
                await asyncio.wait_for(h2_cli.resp_done[h2_probe].wait(), 5)
                self.assertEqual(bytes(h2_cli.resp_body[h2_probe]), DECOY_PAGES["/robots.txt"][2])
                h2_bad = h2_cli.request_raw(
                    [(":method", "CONNECT"), (":protocol", "connect-ip"), (":scheme", "https"), (":authority", "cdn.example.invalid"), (":path", TUNNEL_PATH), ("cookie", "__Host-sid=nope")]
                )
                await asyncio.wait_for(h2_cli.resp_done[h2_bad].wait(), 5)
                self.assertEqual(_header_dict(h2_cli.resp_headers[h2_bad])[b":status"], b"404")
                self.assertEqual(bytes(h2_cli.resp_body[h2_bad]), DECOY_404[2])

                # --- Open authenticated lane 0 (h3) and warm reserve lane 1 (h2) ---
                t0_h3 = h3_cli.request_raw(
                    base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", TUNNEL_PATH.encode()), (b"cookie", valid_c0_bytes)],
                    end_stream=False,
                )
                await asyncio.wait_for(h3_cli.resp_done[t0_h3].wait(), 5)
                self.assertEqual(_header_dict(h3_cli.resp_headers[t0_h3])[b":status"], b"200")

                # Replaying valid_c0 must get decoy 404!
                replay_s = h3_cli.request_raw(
                    base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", TUNNEL_PATH.encode()), (b"cookie", valid_c0_bytes)]
                )
                await asyncio.wait_for(h3_cli.resp_done[replay_s].wait(), 5)
                self.assertEqual(_header_dict(h3_cli.resp_headers[replay_s])[b":status"], b"404")

                valid_c1 = issue_cookie(self.lib, psk, sid, 1, 1, now_sec())
                t1_h2 = h2_cli.request_raw(
                    [(":method", "CONNECT"), (":protocol", "connect-ip"), (":scheme", "https"), (":authority", "cdn.example.invalid"), (":path", TUNNEL_PATH), ("cookie", valid_c1)],
                    end_stream=False,
                )
                await asyncio.wait_for(h2_cli.resp_done[t1_h2].wait(), 5)
                self.assertEqual(_header_dict(h2_cli.resp_headers[t1_h2])[b":status"], b"200")

                def cli_emit(f):
                    raw = frame_bytes(f)
                    targets = [(0, t0_h3, h3_cli), (1, t1_h2, h2_cli)] if f.duplicate_all_healthy else [
                        (0, t0_h3, h3_cli) if f.path == 0 else (1, t1_h2, h2_cli)
                    ]
                    for lane, st, proto in targets:
                        proto.send_dgram(st, raw)

                async def pump(ms=10):
                    t = now_ms()
                    ev = EventC()
                    f = Frame()
                    for lane, d in cli_inbox:
                        self.lib.l3ap2_receive(client_sess, d, len(d), lane, t, c.byref(ev))
                    cli_inbox.clear()
                    while self.lib.l3ap2_poll(client_sess, t, c.byref(f)):
                        cli_emit(f)
                    state.tick_all()
                    await asyncio.sleep(ms / 1000)

                f = Frame()
                self.assertTrue(self.lib.l3ap2_start_path_bind(client_sess, 0, 1, now_ms(), c.byref(f)))
                cli_emit(f)
                self.assertTrue(self.lib.l3ap2_start_path_bind(client_sess, 1, 1, now_ms(), c.byref(f)))
                cli_emit(f)
                for _ in range(15):
                    await pump(10)

                # Verify bulk >32KB passes on warm h2 reserve (lane 1)
                self.assertTrue(self.lib.l3ap2_start_bulk_probe(client_sess, 1, 36864, now_ms(), c.byref(f)))
                cli_emit(f)
                for _ in range(25):
                    await pump(10)
                st1 = LaneStatsC()
                self.lib.l3ap2_lane_stats(client_sess, 1, c.byref(st1))
                self.assertTrue(st1.bulk_32k_ok)

                # Verify UDP datagram + 1500B L3 fallback IP packet work over sticky lane 0 (h3)
                udp_payload = b"dns-query-test-payload"
                self.assertTrue(self.lib.l3ap2_send_udp(client_sess, 7, udp_payload, len(udp_payload), now_ms(), c.byref(f)))
                cli_emit(f)
                big_ip = bytes([0x45, 0, 5, 0xDC, 0, 0, 0, 0, 64, 1, 0, 0]) + bytes(i % 251 for i in range(1488))
                out2 = (Frame * 2)()
                self.assertEqual(self.lib.l3ap2_send_ip(client_sess, big_ip, len(big_ip), now_ms(), c.byref(out2)), 2)
                cli_emit(out2[0])
                cli_emit(out2[1])
                for _ in range(10):
                    await pump(10)
                self.assertEqual(server_received_udp, [(7, udp_payload)])
                self.assertEqual(server_received_ip, [big_ip])

                # --- Inject TSPU-style 16KB freeze on h3 UDP lane 0 mid-stream ---
                sent_total = bytearray()
                self.assertTrue(self.lib.l3ap2_open_stream(client_sess, 1, now_ms(), c.byref(f)))
                cli_emit(f)
                await pump(10)
                for i in range(20):
                    chunk = bytes([(i + 1) % 251]) * 1000
                    sent_total.extend(chunk)
                    if i == 16:
                        # Freeze lane 0 strictly past 16KB (server drops both bulk probe and stream chunks past 16KB)
                        l0_drop_cnt = [0]

                        def freeze_hook(raw):
                            l0_drop_cnt[0] += len(raw)
                            return False

                        state.lane_hooks[(sid, 0)] = freeze_hook
                        # Notify client of server's rx offset (16KB) via StreamResume before freeze hits h2
                        srv_sess = state.sessions[sid]
                        rf = Frame()
                        self.assertTrue(self.lib.l3ap2_send_stream_resume(srv_sess, 1, now_ms(), c.byref(rf)))
                        state.emit_frame(sid, rf)
                    self.assertTrue(self.lib.l3ap2_send_stream(client_sess, 1, chunk, len(chunk), 0, now_ms(), c.byref(f)))
                    cli_emit(f)
                    await pump(5)

                # Start >32KB bulk probe on lane 0: server sends 16KB then drops!
                probe_tx = [0]

                def freeze_after_16k(raw):
                    if raw and raw[0] == 0x08:
                        if probe_tx[0] >= 16384:
                            return False
                        probe_tx[0] += len(raw)
                        return True
                    return False

                state.lane_hooks[(sid, 0)] = freeze_after_16k
                self.assertTrue(self.lib.l3ap2_start_bulk_probe(client_sess, 0, 36864, now_ms(), c.byref(f)))
                cli_emit(f)
                t_start = now_ms()
                migrated_at = None
                for _ in range(180):
                    await pump(15)
                    if self.lib.l3ap2_active_lane(client_sess) == 1 and migrated_at is None:
                        migrated_at = now_ms() - t_start
                        break
                for _ in range(20):
                    await pump(10)

                st0 = LaneStatsC()
                self.lib.l3ap2_lane_stats(client_sess, 0, c.byref(st0))
                self.assertEqual(self.lib.l3ap2_active_lane(client_sess), 1)
                self.assertGreaterEqual(st0.stall_16k_count, 1)
                self.assertEqual(bytes(server_received_stream), bytes(sent_total))
                print(
                    f"E2E_16K_FREEZE migrated_lane=0->1 stall_detect_ms={migrated_at} "
                    f"stream_bytes={len(server_received_stream)}=={len(sent_total)} "
                    f"rejected_probes={self.lib.l3ap2_gate_rejected(state.gate)}"
                )
                decoy_srv.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
