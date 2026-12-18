"""l3ap/2 HTTP/3 (UDP) + HTTP/2 (TCP) carrier adapter with live reverse-proxy decoy.

Runs the C++17 l3ap/2 core via ctypes over real OS UDP/TCP sockets.
All unauthenticated, malformed, expired, replayed, or orphan requests are proxied
unchanged to decoy_upstream so active probes see the real origin site.
"""

import argparse
import asyncio
import ctypes as c
import hashlib
import json
import os
import ssl
import time
from collections import defaultdict
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DatagramReceived, DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import (
    ConnectionTerminated as H2Terminated,
    DataReceived as H2DataReceived,
    RequestReceived as H2RequestReceived,
    ResponseReceived as H2ResponseReceived,
    StreamEnded as H2StreamEnded,
    WindowUpdated as H2WindowUpdated,
)

from l3ap_bridge import (
    EV_BULK_PROBE_DONE,
    EV_CLOSED,
    EV_IP_PACKET,
    EV_MIGRATED,
    EV_STREAM_DATA,
    EV_UDP_DATAGRAM,
    LANE_H2_TCP,
    LANE_H3_UDP,
    SHAPING_OFF,
    SID_LEN,
    EventC,
    Frame,
    LaneStatsC,
    bind,
    decode_capsules,
    encode_datagram_capsule,
    frame_bytes,
    issue_cookie,
    rand_bytes,
)

HOP_BY_HOP = {
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailers",
    b"transfer-encoding",
    b"upgrade",
    b"host",
}


def now_ms():
    return time.monotonic_ns() // 1_000_000


def now_sec():
    return int(time.time())


def _header_dict(headers):
    out = {}
    for k, v in headers:
        kl = k.lower()
        if kl in out:
            out[kl] = out[kl] + b"; " + v if kl == b"cookie" else v
        else:
            out[kl] = v
    return out


async def fetch_upstream(upstream_host, upstream_port, method, path, headers, body=b""):
    """Forwards a non-tunnel HTTP request verbatim to the live decoy origin over HTTP/1.1."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(upstream_host, upstream_port), timeout=5.0
    )
    try:
        method_s = method.decode("latin1")
        path_s = path.decode("latin1")
        req_lines = [f"{method_s} {path_s} HTTP/1.1", f"Host: {upstream_host}:{upstream_port}", "Connection: close"]
        for k, v in headers:
            kl = k.lower()
            if kl.startswith(b":") or kl in HOP_BY_HOP or kl == b"cookie":
                continue
            req_lines.append(f"{k.decode('latin1')}: {v.decode('latin1')}")
        if body:
            req_lines.append(f"Content-Length: {len(body)}")
        raw = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin1") + body
        writer.write(raw)
        await writer.drain()

        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        lines = head[:-4].decode("latin1").split("\r\n")
        status = lines[0].split(" ", 2)[1]
        resp_headers = [(b":status", status.encode("ascii"))]
        for line in lines[1:]:
            if ":" not in line:
                continue
            name, val = line.split(":", 1)
            nl = name.strip().lower().encode("latin1")
            if nl in HOP_BY_HOP:
                continue
            resp_headers.append((nl, val.strip().encode("latin1")))
        resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
        return resp_headers, resp_body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class ServerState:
    """Shared DecoyGate + session registry across both h3 (UDP) and h2 (TCP) listeners."""

    def __init__(self, lib, psk, tunnel_path, decoy_host, decoy_port, shaping=SHAPING_OFF, on_event=None, test_echo=False):
        self.lib = lib
        self.psk = psk
        self.tunnel_path = tunnel_path
        self.decoy_host = decoy_host
        self.decoy_port = decoy_port
        self.shaping = shaping
        self.on_event = on_event
        self.test_echo = test_echo
        self.gate = lib.l3ap2_gate_create(psk, tunnel_path.encode("ascii"))
        if not self.gate:
            raise RuntimeError("gate create failed")
        self.sessions = {}       # sid_bytes -> session_ptr
        self.lane_senders = {}   # sid_bytes -> {lane: callable(bytes)}
        self.lane_hooks = {}     # (sid_bytes, lane) -> optional hook(bytes) -> bool (drop if False)
        self.events = []

    def close(self):
        for s in self.sessions.values():
            self.lib.l3ap2_session_close(s)
        self.sessions.clear()
        self.lib.l3ap2_gate_close(self.gate)

    def inspect(self, method, protocol, path, cookie):
        sid_buf = (c.c_ubyte * SID_LEN)()
        lane_v = c.c_uint8()
        epoch_v = c.c_uint32()
        is_new_v = c.c_uint8()
        ok = self.lib.l3ap2_gate_inspect(
            self.gate,
            method.encode("latin1"),
            protocol.encode("latin1"),
            path.encode("latin1"),
            cookie.encode("latin1") if cookie else b"",
            now_sec(),
            c.byref(sid_buf),
            c.byref(lane_v),
            c.byref(epoch_v),
            c.byref(is_new_v),
        )
        if not ok:
            return None
        return bytes(sid_buf), int(lane_v.value), int(epoch_v.value), bool(is_new_v.value)

    def bind_lane(self, sid, lane, kind, epoch, sender):
        sess = self.sessions.get(sid)
        if sess is None:
            sess = self.lib.l3ap2_session_create()
            self.lib.l3ap2_session_init_auth(sess, self.psk, sid, 1)
            self.lib.l3ap2_session_set_shaping(sess, self.shaping)
            self.sessions[sid] = sess
            self.lane_senders[sid] = {}
        self.lib.l3ap2_register_lane(sess, lane, kind, epoch, now_ms())
        self.lane_senders[sid][lane] = sender
        return sess

    def emit_frame(self, sid, frame):
        raw = frame_bytes(frame)
        senders = self.lane_senders.get(sid, {})
        targets = list(senders.items()) if frame.duplicate_all_healthy else [(frame.path, senders.get(frame.path))]
        for lane, send_fn in targets:
            if not send_fn:
                continue
            hook = self.lane_hooks.get((sid, lane))
            if hook is not None and not hook(raw):
                continue
            send_fn(raw)

    def handle_incoming(self, sid, lane, raw):
        sess = self.sessions.get(sid)
        if not sess:
            return
        ev = EventC()
        t = now_ms()
        if self.lib.l3ap2_receive(sess, raw, len(raw), lane, t, c.byref(ev)):
            data = bytes(ev.data[: ev.size])
            self.events.append((sid, ev.kind, ev.path, ev.id, ev.offset, ev.flags, data))
            if self.on_event:
                self.on_event(self, sid, ev, data)
        f = Frame()
        while self.lib.l3ap2_poll(sess, t, c.byref(f)):
            self.emit_frame(sid, f)

    def tick_all(self):
        t = now_ms()
        f = Frame()
        for sid, sess in list(self.sessions.items()):
            while self.lib.l3ap2_poll(sess, t, c.byref(f)):
                self.emit_frame(sid, f)


class H3ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, state, **kwargs):
        super().__init__(*args, **kwargs)
        self.state = state
        self._http = H3Connection(self._quic, enable_datagrams=True)
        self._tunnel_streams = {}  # stream_id -> (sid, lane)
        self._echo_streams = set()
        self._req_body = defaultdict(bytearray)
        self._req_meta = {}

    def _send_h3_dgram(self, stream_id, raw):
        self._http.send_datagram(stream_id, raw)
        self.transmit()

    def _handle_h3_headers(self, stream_id, headers, stream_ended):
        hd = _header_dict(headers)
        method = hd.get(b":method", b"").decode("latin1")
        protocol = hd.get(b":protocol", b"").decode("latin1")
        path = hd.get(b":path", b"").decode("latin1")
        cookie = hd.get(b"cookie", b"").decode("latin1")

        auth = self.state.inspect(method, protocol, path, cookie)
        if auth is not None:
            sid, lane, epoch, _ = auth
            if method.upper() == "POST":
                # Native H3 STREAM Split-L4: zero 16-byte l3ap per-chunk header on the wire.
                if self.state.test_echo:
                    self._echo_streams.add(stream_id)
                    self._http.send_headers(stream_id, [(b":status", b"200"), (b"content-type", b"application/octet-stream")], end_stream=stream_ended)
                    self.transmit()
                    return
                asyncio.create_task(self._proxy_decoy(stream_id, b"GET", hd.get(b":path", b"/"), headers, b""))
                return
            self._tunnel_streams[stream_id] = (sid, lane)
            self.state.bind_lane(
                sid,
                lane,
                LANE_H3_UDP,
                epoch,
                lambda raw, st=stream_id: self._send_h3_dgram(st, raw),
            )
            self._http.send_headers(stream_id, [(b":status", b"200"), (b"capsule-protocol", b"?1")])
            self.transmit()
            return

        if method.upper() == "CONNECT":
            # Unauthenticated CONNECT never enters the origin as an HTTP/1.1 tunnel; fetch decoy page via GET.
            asyncio.create_task(self._proxy_decoy(stream_id, b"GET", hd.get(b":path", b"/"), headers, b""))
            return
        if stream_ended:
            asyncio.create_task(self._proxy_decoy(stream_id, hd.get(b":method", b"GET"), hd.get(b":path", b"/"), headers, b""))
        else:
            self._req_meta[stream_id] = (hd.get(b":method", b"GET"), hd.get(b":path", b"/"), headers)

    async def _proxy_decoy(self, stream_id, method, path, headers, body):
        resp_headers, resp_body = await fetch_upstream(
            self.state.decoy_host, self.state.decoy_port, method, path, headers, body
        )
        self._http.send_headers(stream_id, resp_headers, end_stream=not resp_body)
        if resp_body:
            self._http.send_data(stream_id, resp_body, end_stream=True)
        self.transmit()

    def quic_event_received(self, event):
        for hev in self._http.handle_event(event):
            if isinstance(hev, HeadersReceived):
                self._handle_h3_headers(hev.stream_id, hev.headers, hev.stream_ended)
            elif isinstance(hev, DataReceived):
                if hev.stream_id in self._echo_streams:
                    self._http.send_data(hev.stream_id, hev.data, end_stream=hev.stream_ended)
                    if hev.stream_ended:
                        self._echo_streams.discard(hev.stream_id)
                    self.transmit()
                elif hev.stream_id in self._req_meta:
                    self._req_body[hev.stream_id].extend(hev.data)
                    if hev.stream_ended:
                        method, path, headers = self._req_meta.pop(hev.stream_id)
                        body = bytes(self._req_body.pop(hev.stream_id))
                        asyncio.create_task(self._proxy_decoy(hev.stream_id, method, path, headers, body))
            elif isinstance(hev, DatagramReceived):
                info = self._tunnel_streams.get(hev.stream_id)
                if info is not None:
                    self.state.handle_incoming(info[0], info[1], hev.data)


class H2ServerProtocol(asyncio.Protocol):
    """RFC 9297/9484 Extended CONNECT over HTTP/2 + live decoy reverse-proxy."""

    def __init__(self, state):
        self.state = state
        self.conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
        self.transport = None
        self._tunnel_streams = {}  # stream_id -> (sid, lane)
        self._echo_streams = set()
        self._echo_pending = defaultdict(bytearray)
        self._echo_fin = set()
        self._cap_buf = defaultdict(bytearray)
        self._req_meta = {}
        self._req_body = defaultdict(bytearray)

    def connection_made(self, transport):
        self.transport = transport
        self.conn.initiate_connection()
        self.conn.update_settings({8: 1})  # RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL
        self.transport.write(self.conn.data_to_send())

    def _send_capsule(self, stream_id, raw):
        if not self.transport or self.transport.is_closing():
            return
        cap = encode_datagram_capsule(raw)
        if self.conn.local_flow_control_window(stream_id) < len(cap):
            return
        self.conn.send_data(stream_id, cap)
        self.transport.write(self.conn.data_to_send())

    async def _proxy_decoy(self, stream_id, method, path, headers, body):
        resp_headers, resp_body = await fetch_upstream(
            self.state.decoy_host, self.state.decoy_port, method, path, headers, body
        )
        str_headers = [(k.decode("latin1"), v.decode("latin1")) for k, v in resp_headers]
        self.conn.send_headers(stream_id, str_headers, end_stream=not resp_body)
        if resp_body:
            for pos in range(0, len(resp_body), 16384):
                chunk = resp_body[pos : pos + 16384]
                self.conn.send_data(stream_id, chunk, end_stream=(pos + len(chunk) >= len(resp_body)))
        if self.transport and not self.transport.is_closing():
            self.transport.write(self.conn.data_to_send())

    def _flush_echo(self, stream_id):
        buf = self._echo_pending[stream_id]
        max_frame = max(1, min(self.conn.max_outbound_frame_size, 16384))
        while buf:
            win = self.conn.local_flow_control_window(stream_id)
            if win <= 0:
                return
            take = min(len(buf), win, max_frame)
            chunk = bytes(buf[:take])
            del buf[:take]
            is_end = (not buf) and (stream_id in self._echo_fin)
            self.conn.send_data(stream_id, chunk, end_stream=is_end)
            if is_end:
                self._echo_fin.discard(stream_id)
                self._echo_streams.discard(stream_id)
        if not buf and stream_id in self._echo_fin:
            self.conn.send_data(stream_id, b"", end_stream=True)
            self._echo_fin.discard(stream_id)
            self._echo_streams.discard(stream_id)

    def data_received(self, data):
        events = self.conn.receive_data(data)
        for ev in events:
            if isinstance(ev, H2RequestReceived):
                hdrs = [(k.encode("latin1"), v.encode("latin1")) for k, v in ev.headers]
                hd = _header_dict(hdrs)
                method = hd.get(b":method", b"").decode("latin1")
                protocol = hd.get(b":protocol", b"").decode("latin1")
                path = hd.get(b":path", b"").decode("latin1")
                cookie = hd.get(b"cookie", b"").decode("latin1")
                auth = self.state.inspect(method, protocol, path, cookie)
                if auth is not None:
                    sid, lane, epoch, _ = auth
                    if method.upper() == "POST":
                        if self.state.test_echo:
                            self._echo_streams.add(ev.stream_id)
                            self.conn.send_headers(ev.stream_id, [(":status", "200"), ("content-type", "application/octet-stream")])
                        else:
                            asyncio.create_task(self._proxy_decoy(ev.stream_id, b"GET", hd.get(b":path", b"/"), hdrs, b""))
                    else:
                        self._tunnel_streams[ev.stream_id] = (sid, lane)
                        self.state.bind_lane(
                            sid,
                            lane,
                            LANE_H2_TCP,
                            epoch,
                            lambda raw, st=ev.stream_id: self._send_capsule(st, raw),
                        )
                        self.conn.send_headers(ev.stream_id, [(":status", "200"), ("capsule-protocol", "?1")])
                elif method.upper() == "CONNECT":
                    asyncio.create_task(self._proxy_decoy(ev.stream_id, b"GET", hd.get(b":path", b"/"), hdrs, b""))
                else:
                    self._req_meta[ev.stream_id] = (hd.get(b":method", b"GET"), hd.get(b":path", b"/"), hdrs)
            elif isinstance(ev, H2DataReceived):
                self.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                if ev.stream_id in self._echo_streams:
                    if ev.data:
                        self._echo_pending[ev.stream_id].extend(ev.data)
                        self._flush_echo(ev.stream_id)
                elif ev.stream_id in self._tunnel_streams:
                    buf = self._cap_buf[ev.stream_id]
                    buf.extend(ev.data)
                    frames, rem = decode_capsules(bytes(buf))
                    buf[:] = rem
                    sid, lane = self._tunnel_streams[ev.stream_id]
                    for fr in frames:
                        self.state.handle_incoming(sid, lane, fr)
                elif ev.stream_id in self._req_meta:
                    self._req_body[ev.stream_id].extend(ev.data)
            elif isinstance(ev, H2StreamEnded):
                if ev.stream_id in self._echo_streams:
                    self._echo_fin.add(ev.stream_id)
                    self._flush_echo(ev.stream_id)
                elif ev.stream_id in self._req_meta:
                    method, path, hdrs = self._req_meta.pop(ev.stream_id)
                    body = bytes(self._req_body.pop(ev.stream_id, b""))
                    asyncio.create_task(self._proxy_decoy(ev.stream_id, method, path, hdrs, body))
            elif isinstance(ev, H2WindowUpdated):
                if ev.stream_id == 0:
                    for sid in list(self._echo_streams):
                        self._flush_echo(sid)
                elif ev.stream_id in self._echo_streams:
                    self._flush_echo(ev.stream_id)
            elif isinstance(ev, (H2Terminated,)):
                self.transport.close()
                return
        if self.transport and not self.transport.is_closing():
            out = self.conn.data_to_send()
            if out:
                self.transport.write(out)


class H3ClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, on_dgram, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic, enable_datagrams=True)
        self.on_dgram = on_dgram
        self.resp_headers = {}
        self.resp_body = defaultdict(bytearray)
        self.resp_done = {}

    def request_raw(self, headers, body=b"", end_stream=True):
        sid = self._quic.get_next_available_stream_id()
        self.resp_done[sid] = asyncio.Event()
        self._http.send_headers(sid, headers, end_stream=end_stream and not body)
        if body:
            self._http.send_data(sid, body, end_stream=end_stream)
        self.transmit()
        return sid

    def send_dgram(self, stream_id, raw):
        self._http.send_datagram(stream_id, raw)
        self.transmit()

    def quic_event_received(self, event):
        for hev in self._http.handle_event(event):
            if isinstance(hev, HeadersReceived):
                self.resp_headers[hev.stream_id] = hev.headers
                if hev.stream_ended and hev.stream_id in self.resp_done:
                    self.resp_done[hev.stream_id].set()
                elif hev.stream_id in self.resp_done and _header_dict(hev.headers).get(b":status") == b"200" and _header_dict(hev.headers).get(b"capsule-protocol") == b"?1":
                    self.resp_done[hev.stream_id].set()
            elif isinstance(hev, DataReceived):
                self.resp_body[hev.stream_id].extend(hev.data)
                if hev.stream_ended and hev.stream_id in self.resp_done:
                    self.resp_done[hev.stream_id].set()
            elif isinstance(hev, DatagramReceived):
                self.on_dgram(hev.data)


class H2ClientProtocol(asyncio.Protocol):
    def __init__(self, on_dgram):
        self.conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
        self.transport = None
        self.on_dgram = on_dgram
        self.connected = asyncio.Event()
        self.resp_headers = {}
        self.resp_body = defaultdict(bytearray)
        self.resp_done = {}
        self.tunnel_streams = set()
        self._cap_buf = defaultdict(bytearray)

    def connection_made(self, transport):
        self.transport = transport
        self.conn.initiate_connection()
        self.transport.write(self.conn.data_to_send())
        self.connected.set()

    def request_raw(self, headers, end_stream=True):
        sid = self.conn.get_next_available_stream_id()
        self.resp_done[sid] = asyncio.Event()
        if not end_stream and any(k == ":protocol" for k, _ in headers):
            self.tunnel_streams.add(sid)
        self.conn.send_headers(sid, headers, end_stream=end_stream)
        self.transport.write(self.conn.data_to_send())
        return sid

    def send_dgram(self, stream_id, raw):
        if not self.transport or self.transport.is_closing():
            return
        self.conn.send_data(stream_id, encode_datagram_capsule(raw))
        self.transport.write(self.conn.data_to_send())

    def data_received(self, data):
        for ev in self.conn.receive_data(data):
            if isinstance(ev, H2ResponseReceived):
                hdrs = [(k.encode("latin1"), v.encode("latin1")) for k, v in ev.headers]
                self.resp_headers[ev.stream_id] = hdrs
                if ev.stream_id in self.tunnel_streams and ev.stream_id in self.resp_done:
                    self.resp_done[ev.stream_id].set()
            elif isinstance(ev, H2DataReceived):
                self.conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                if ev.stream_id in self.tunnel_streams:
                    buf = self._cap_buf[ev.stream_id]
                    buf.extend(ev.data)
                    frames, rem = decode_capsules(bytes(buf))
                    buf[:] = rem
                    for fr in frames:
                        self.on_dgram(fr)
                else:
                    self.resp_body[ev.stream_id].extend(ev.data)
            elif isinstance(ev, H2StreamEnded):
                if ev.stream_id in self.resp_done:
                    self.resp_done[ev.stream_id].set()
            elif isinstance(ev, H2WindowUpdated):
                pass
        if self.transport and not self.transport.is_closing():
            out = self.conn.data_to_send()
            if out:
                self.transport.write(out)


def make_tls_server_ctx(cert_path, key_path):
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    ctx.set_alpn_protocols(["h2"])
    return ctx


def make_tls_client_ctx(ca_path=None, server_name=None):
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path) if ca_path else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    if server_name is None and ca_path is None:
        ctx.check_hostname = False
    return ctx


async def run_server(cfg_path, lib_path, test_echo=False):
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    lib = bind(lib_path)
    psk = bytes.fromhex(cfg["psk_hex"])
    if len(psk) != 32:
        raise ValueError("psk_hex must be 64 hex chars (32 bytes)")
    state = ServerState(
        lib,
        psk,
        cfg["tunnel_path"],
        cfg["decoy_upstream_host"],
        int(cfg["decoy_upstream_port"]),
        shaping=int(cfg.get("shaping", 0)),
        test_echo=test_echo or bool(cfg.get("test_echo", False)),
    )
    qcfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"], max_datagram_frame_size=65536)
    qcfg.load_cert_chain(cfg["cert_path"], cfg["key_path"])
    h3_server = await serve(
        cfg["listen_host"],
        int(cfg["listen_port"]),
        configuration=qcfg,
        create_protocol=lambda *a, **kw: H3ServerProtocol(*a, state=state, **kw),
    )
    loop = asyncio.get_running_loop()
    ssl_ctx = make_tls_server_ctx(cfg["cert_path"], cfg["key_path"])
    h2_server = await loop.create_server(
        lambda: H2ServerProtocol(state),
        cfg["listen_host"],
        int(cfg["listen_port"]),
        ssl=ssl_ctx,
    )
    print(f"l3ap/2 listening h3+h2 on {cfg['listen_host']}:{cfg['listen_port']} decoy->{cfg['decoy_upstream_host']}:{cfg['decoy_upstream_port']}", flush=True)
    try:
        while True:
            state.tick_all()
            await asyncio.sleep(0.01)
    finally:
        h2_server.close()
        h3_server.close()
        state.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="l3ap/2 h3+h2 server node")
    parser.add_argument("--config", required=True)
    parser.add_argument("--lib", required=True)
    parser.add_argument("--test-echo", action="store_true", help="enable authenticated POST Split-L4 echo for benchmarking")
    args = parser.parse_args()
    asyncio.run(run_server(args.config, args.lib, test_echo=args.test_echo))
