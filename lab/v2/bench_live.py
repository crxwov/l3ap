"""Live h3/h2 benchmark & active-probe verifier for l3ap/2 (localhost/netem or remote VPS)."""

import argparse
import asyncio
import ctypes as c
import json
import os
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "transport"))

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

from l3ap_bridge import (
    Frame,
    EventC,
    LaneStatsC,
    SID_LEN,
    bind,
    frame_bytes,
    issue_cookie,
    rand_bytes,
)
from l3ap_node import (
    H2ClientProtocol,
    H3ClientProtocol,
    _header_dict,
    make_tls_client_ctx,
    now_ms,
    now_sec,
)


async def run_bench(host, port, sni, psk_hex, tunnel_path, lib_path, cert_path=None, label="live"):
    lib = bind(lib_path)
    psk = bytes.fromhex(psk_hex)
    sid = rand_bytes(lib, SID_LEN)
    ca_bytes = Path(cert_path).read_bytes() if cert_path else None
    qcfg = QuicConfiguration(
        is_client=True,
        server_name=sni,
        alpn_protocols=["h3"],
        max_datagram_frame_size=65536,
        cadata=ca_bytes,
        verify_mode=c.c_int(0).value if not ca_bytes else None,
    )
    if not ca_bytes:
        import ssl

        qcfg.verify_mode = ssl.CERT_NONE
    tls_ctx = make_tls_client_ctx(ca_path=cert_path, server_name=sni)
    if not ca_bytes:
        import ssl

        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

    result = {"label": label, "host": "redacted", "port": port}
    cli_inbox = []

    async with AsyncExitStack() as stack:
        t0 = time.perf_counter()
        h3_cli = await stack.enter_async_context(
            connect(
                host,
                port,
                configuration=qcfg,
                create_protocol=lambda *a, **kw: H3ClientProtocol(
                    *a, on_dgram=lambda d: cli_inbox.append((0, d)), **kw
                ),
            )
        )
        result["h3_handshake_ms"] = round((time.perf_counter() - t0) * 1000, 1)

        loop = asyncio.get_running_loop()
        t0 = time.perf_counter()
        _, h2_cli = await loop.create_connection(
            lambda: H2ClientProtocol(on_dgram=lambda d: cli_inbox.append((1, d))),
            host,
            port,
            ssl=tls_ctx,
            server_hostname=sni,
        )
        stack.callback(h2_cli.transport.close)
        await asyncio.wait_for(h2_cli.connected.wait(), 10)
        result["h2_handshake_ms"] = round((time.perf_counter() - t0) * 1000, 1)

        base_h3 = [(b":scheme", b"https"), (b":authority", sni.encode("ascii"))]

        # 1. Active probing verification (both h3 and h2).
        s_root = h3_cli.request_raw(base_h3 + [(b":method", b"GET"), (b":path", b"/")])
        await asyncio.wait_for(h3_cli.resp_done[s_root].wait(), 10)
        root_status = _header_dict(h3_cli.resp_headers[s_root])[b":status"].decode()
        root_len = len(h3_cli.resp_body[s_root])

        bad_checks = []
        for method, proto, cookie in (
            (b"GET", None, None),
            (b"POST", None, None),
            (b"CONNECT", b"connect-ip", None),
            (b"CONNECT", b"connect-ip", b"__Host-sid=invalid"),
        ):
            hdrs = list(base_h3) + [(b":method", method)]
            if proto:
                hdrs.append((b":protocol", proto))
            hdrs.append((b":path", tunnel_path.encode("ascii")))
            if cookie:
                hdrs.append((b"cookie", cookie))
            ps = h3_cli.request_raw(hdrs)
            await asyncio.wait_for(h3_cli.resp_done[ps].wait(), 10)
            bad_checks.append((_header_dict(h3_cli.resp_headers[ps])[b":status"].decode(), len(h3_cli.resp_body[ps])))

        h2_bad = h2_cli.request_raw(
            [(":method", "POST"), (":scheme", "https"), (":authority", sni), (":path", tunnel_path)]
        )
        await asyncio.wait_for(h2_cli.resp_done[h2_bad].wait(), 10)
        bad_checks.append((_header_dict(h2_cli.resp_headers[h2_bad])[b":status"].decode(), len(h2_cli.resp_body[h2_bad])))

        result["probe_root"] = {"status": root_status, "bytes": root_len}
        result["probes_all_404_identical"] = len(set(bad_checks)) == 1 and bad_checks[0][0] == "404"
        result["probe_404_sample"] = bad_checks[0]

        # 2. Authenticate lane 0 (h3) and warm reserve lane 1 (h2).
        c0 = issue_cookie(lib, psk, sid, 0, 1, now_sec())
        t0_h3 = h3_cli.request_raw(
            base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", tunnel_path.encode()), (b"cookie", c0.encode())],
            end_stream=False,
        )
        await asyncio.wait_for(h3_cli.resp_done[t0_h3].wait(), 10)
        assert _header_dict(h3_cli.resp_headers[t0_h3])[b":status"] == b"200"

        # Replay of c0 must return decoy 404.
        rs = h3_cli.request_raw(
            base_h3 + [(b":method", b"CONNECT"), (b":protocol", b"connect-ip"), (b":path", tunnel_path.encode()), (b"cookie", c0.encode())]
        )
        await asyncio.wait_for(h3_cli.resp_done[rs].wait(), 10)
        result["replay_rejected"] = _header_dict(h3_cli.resp_headers[rs])[b":status"] == b"404"

        c1 = issue_cookie(lib, psk, sid, 1, 1, now_sec())
        t1_h2 = h2_cli.request_raw(
            [(":method", "CONNECT"), (":protocol", "connect-ip"), (":scheme", "https"), (":authority", sni), (":path", tunnel_path), ("cookie", c1)],
            end_stream=False,
        )
        await asyncio.wait_for(h2_cli.resp_done[t1_h2].wait(), 10)
        assert _header_dict(h2_cli.resp_headers[t1_h2])[b":status"] == b"200"

        client_sess = lib.l3ap2_session_create()
        stack.callback(lib.l3ap2_session_close, client_sess)
        lib.l3ap2_session_init_auth(client_sess, psk, sid, 0)

        def emit(f):
            raw = frame_bytes(f)
            targets = [(0, t0_h3, h3_cli), (1, t1_h2, h2_cli)] if f.duplicate_all_healthy else [
                (0, t0_h3, h3_cli) if f.path == 0 else (1, t1_h2, h2_cli)
            ]
            for _, st, proto in targets:
                proto.send_dgram(st, raw)

        async def pump(ms=10):
            t = now_ms()
            ev = EventC()
            f = Frame()
            for lane, d in cli_inbox:
                lib.l3ap2_receive(client_sess, d, len(d), lane, t, c.byref(ev))
            cli_inbox.clear()
            while lib.l3ap2_poll(client_sess, t, c.byref(f)):
                emit(f)
            await asyncio.sleep(ms / 1000)

        f = Frame()
        assert lib.l3ap2_start_path_bind(client_sess, 0, 1, now_ms(), c.byref(f))
        emit(f)
        assert lib.l3ap2_start_path_bind(client_sess, 1, 1, now_ms(), c.byref(f))
        emit(f)
        for _ in range(30):
            await pump(10)

        # 3. Dual >32KB bulk healthchecks on BOTH h3 (lane 0) and h2 (lane 1).
        for lane, key in ((0, "h3_bulk36k_ms"), (1, "h2_bulk36k_ms")):
            tb = time.perf_counter()
            assert lib.l3ap2_start_bulk_probe(client_sess, lane, 36864, now_ms(), c.byref(f))
            emit(f)
            st = LaneStatsC()
            ok = False
            for _ in range(500):
                await pump(10)
                lib.l3ap2_lane_stats(client_sess, lane, c.byref(st))
                if st.bulk_32k_ok:
                    ok = True
                    break
            result[key] = round((time.perf_counter() - tb) * 1000, 1) if ok else None

        # 4. Native H3 STREAM Split-L4 echo (64KB payload, zero 16B l3ap header!).
        payload = os.urandom(65536)
        c_s0 = issue_cookie(lib, psk, sid, 0, 2, now_sec())
        th = time.perf_counter()
        sp = h3_cli.request_raw(
            base_h3 + [(b":method", b"POST"), (b":path", tunnel_path.encode()), (b"content-type", b"application/octet-stream"), (b"cookie", c_s0.encode())],
            body=payload,
            end_stream=True,
        )
        await asyncio.wait_for(h3_cli.resp_done[sp].wait(), 15)
        dt_h3 = time.perf_counter() - th
        h3_ok = bytes(h3_cli.resp_body[sp]) == payload
        result["h3_stream_64k"] = {
            "ok": h3_ok,
            "ms": round(dt_h3 * 1000, 1),
            "mbps_rtt": round((len(payload) * 2 * 8) / (dt_h3 * 1e6), 2),
        }

        # 5. Native H2 STREAM Split-L4 echo (64KB payload over TLS 1.3/TCP!).
        c_s1 = issue_cookie(lib, psk, sid, 1, 2, now_sec())
        th2 = time.perf_counter()
        sp2 = h2_cli.request_raw(
            [(":method", "POST"), (":scheme", "https"), (":authority", sni), (":path", tunnel_path), ("content-type", "application/octet-stream"), ("cookie", c_s1)],
            end_stream=False,
        )
        pos = 0
        while pos < len(payload):
            win = h2_cli.conn.local_flow_control_window(sp2)
            if win <= 0:
                await asyncio.sleep(0.005)
                continue
            step = min(len(payload) - pos, win, h2_cli.conn.max_outbound_frame_size, 16384)
            chunk = payload[pos : pos + step]
            pos += step
            h2_cli.conn.send_data(sp2, chunk, end_stream=(pos >= len(payload)))
            h2_cli.transport.write(h2_cli.conn.data_to_send())
        await asyncio.wait_for(h2_cli.resp_done[sp2].wait(), 15)
        dt_h2 = time.perf_counter() - th2
        h2_ok = bytes(h2_cli.resp_body[sp2]) == payload
        result["h2_stream_64k"] = {
            "ok": h2_ok,
            "ms": round(dt_h2 * 1000, 1),
            "mbps_rtt": round((len(payload) * 2 * 8) / (dt_h2 * 1e6), 2),
        }

        # Re-send a quick single-byte RTT ping on H3 native STREAM vs H2 native STREAM.
        for kind in ("h3", "h2"):
            rtts = []
            for i in range(5):
                ep = 3 + i
                ck = issue_cookie(lib, psk, sid, 0 if kind == "h3" else 1, ep, now_sec())
                t1 = time.perf_counter()
                if kind == "h3":
                    sid_p = h3_cli.request_raw(
                        base_h3 + [(b":method", b"POST"), (b":path", tunnel_path.encode()), (b"cookie", ck.encode())],
                        body=b"ping",
                        end_stream=True,
                    )
                    await asyncio.wait_for(h3_cli.resp_done[sid_p].wait(), 10)
                    assert bytes(h3_cli.resp_body[sid_p]) == b"ping"
                else:
                    sid_p = h2_cli.request_raw(
                        [(":method", "POST"), (":scheme", "https"), (":authority", sni), (":path", tunnel_path), ("cookie", ck)],
                        end_stream=False,
                    )
                    h2_cli.conn.send_data(sid_p, b"ping", end_stream=True)
                    h2_cli.transport.write(h2_cli.conn.data_to_send())
                    await asyncio.wait_for(h2_cli.resp_done[sid_p].wait(), 10)
                    assert bytes(h2_cli.resp_body[sid_p]) == b"ping"
                rtts.append(round((time.perf_counter() - t1) * 1000, 1))
            result[f"{kind}_ping_ms"] = rtts

    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=18443)
    p.add_argument("--sni", required=True)
    p.add_argument("--psk-hex", required=True)
    p.add_argument("--tunnel-path", default="/api/v1/sync")
    p.add_argument("--lib", required=True)
    p.add_argument("--cert", default=None)
    p.add_argument("--label", default="live")
    a = p.parse_args()
    asyncio.run(run_bench(a.host, a.port, a.sni, a.psk_hex, a.tunnel_path, a.lib, a.cert, a.label))
