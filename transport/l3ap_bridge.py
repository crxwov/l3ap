"""Shared ctypes binding for the C++17 l3ap/2 core library (.dll / .so).

The Python call signatures remain stable. Direct native clients must migrate to
the length-checked v2 exports documented in lab/v2/bridge-abi.md.
"""

import ctypes as c
from pathlib import Path

MAX_FRAME = 1136
MAX_IP_PACKET = 1500
PSK_LEN = 32
SID_LEN = 16
NONCE_LEN = 8

LANE_H3_UDP = 0
LANE_H2_TCP = 1

STATE_UNBOUND = 0
STATE_HANDSHAKE_PENDING = 1
STATE_HEALTHY = 2
STATE_STALLED_16K = 3
STATE_HELD = 4

SHAPING_OFF = 0
SHAPING_BUCKET = 1
SHAPING_ADAPTIVE = 2

EV_NONE = 0
EV_IP_PACKET = 1
EV_STREAM_DATA = 2
EV_UDP_DATAGRAM = 3
EV_CONTROL = 4
EV_BULK_PROBE_DONE = 5
EV_MIGRATED = 6
EV_CLOSED = 7

STREAM_FLAG_FIN = 1
STREAM_FLAG_RESET = 2
STREAM_FLAG_OPEN = 4

MIGRATE_HANDSHAKE_FAIL = 1
MIGRATE_STALL_16K = 2
MIGRATE_DEGRADED = 3
MIGRATE_MANUAL = 4


class Frame(c.Structure):
    _fields_ = [
        ("data", c.c_ubyte * MAX_FRAME),
        ("size", c.c_uint),
        ("path", c.c_uint),
        ("duplicate_all_healthy", c.c_bool),
    ]


class EventC(c.Structure):
    _fields_ = [
        ("kind", c.c_uint8),
        ("flags", c.c_uint8),
        ("reserved", c.c_uint16),
        ("path", c.c_uint32),
        ("id", c.c_uint32),
        ("size", c.c_uint32),
        ("offset", c.c_uint64),
        ("data", c.c_ubyte * MAX_IP_PACKET),
    ]


class LaneStatsC(c.Structure):
    _fields_ = [
        ("kind", c.c_uint8),
        ("state", c.c_uint8),
        ("bound", c.c_uint8),
        ("handshake_ok", c.c_uint8),
        ("bulk_32k_ok", c.c_uint8),
        ("pad", c.c_uint8 * 3),
        ("epoch", c.c_uint32),
        ("stall_16k_count", c.c_uint32),
        ("timeout_rounds", c.c_uint32),
        ("cwnd_bytes", c.c_uint32),
        ("bytes_in_flight", c.c_uint32),
        ("srtt_ms", c.c_uint64),
        ("bytes_tx", c.c_uint64),
        ("bytes_rx", c.c_uint64),
    ]


def _buffer_nbytes(value, *, writable=False):
    """Return the available size of a Python-owned buffer, including byref offsets."""
    if value is None:
        return 0
    if isinstance(value, bytes):
        if writable:
            raise TypeError("output buffer must be writable")
        return len(value)
    owner = getattr(value, "_obj", value)
    if not isinstance(owner, (c.Array, c.Structure, c.Union)):
        raise TypeError("buffer capacity is unknown; use the explicit v2 native API")
    size = c.sizeof(owner)
    address = c.cast(value, c.c_void_p).value
    offset = address - c.addressof(owner) if address is not None else -1
    if offset < 0 or offset > size:
        raise ValueError("buffer pointer is outside its owning object")
    return size - offset


def bind(lib_path):
    dll = c.CDLL(str(Path(lib_path).resolve()))
    p, u8, u16, u32, u64, u, sz, i = (
        c.c_void_p,
        c.c_uint8,
        c.c_uint16,
        c.c_uint32,
        c.c_uint64,
        c.c_uint,
        c.c_size_t,
        c.c_int,
    )
    sigs = (
        ("l3ap2_session_create", p, []),
        ("l3ap2_session_close", None, [p]),
        ("l3ap2_session_init_auth_v2", i, [p, c.c_char_p, sz, c.c_char_p, sz, i]),
        ("l3ap2_session_set_shaping", None, [p, u8]),
        ("l3ap2_register_lane", i, [p, u, u8, u32, u64]),
        ("l3ap2_start_path_bind", i, [p, u, u32, u64, p]),
        ("l3ap2_start_bulk_probe", i, [p, u, u32, u64, p]),
        ("l3ap2_update_carrier", None, [p, u, u64, u64, u32, u32, u32, u16, i]),
        ("l3ap2_open_stream", i, [p, u32, u64, p]),
        ("l3ap2_send_stream", i, [p, u32, c.c_char_p, sz, u8, u64, p]),
        ("l3ap2_send_stream_resume", i, [p, u32, u64, p]),
        ("l3ap2_send_udp", i, [p, u32, c.c_char_p, sz, u64, p]),
        ("l3ap2_send_ip_v2", u, [p, c.c_char_p, sz, u64, p, sz]),
        ("l3ap2_receive", i, [p, c.c_char_p, sz, u, u64, p]),
        ("l3ap2_poll", i, [p, u64, p]),
        ("l3ap2_force_migrate", i, [p, u, u8, u64]),
        ("l3ap2_active_lane", u, [p]),
        ("l3ap2_migrations", u64, [p]),
        ("l3ap2_rejected_unbound", u64, [p]),
        ("l3ap2_frag_drops", u64, [p]),
        ("l3ap2_data_bytes_tx", u64, [p]),
        ("l3ap2_wire_bytes_tx", u64, [p]),
        ("l3ap2_stream_rx_offset", u64, [p, u32]),
        ("l3ap2_stream_tx_acked", u64, [p, u32]),
        ("l3ap2_lane_stats", None, [p, u, p]),
        ("l3ap2_gate_create_v2", p, [c.c_char_p, sz, c.c_char_p]),
        ("l3ap2_gate_close", None, [p]),
        ("l3ap2_gate_inspect_v2", i, [p, c.c_char_p, c.c_char_p, c.c_char_p, c.c_char_p, u32, p, sz, p, p, p]),
        ("l3ap2_gate_rejected", u64, [p]),
        ("l3ap2_issue_cookie_v2", i, [c.c_char_p, sz, c.c_char_p, sz, u8, u32, u32, c.c_char_p, sz, p, sz]),
        ("l3ap2_random_bytes", i, [p, sz]),
        ("l3ap2_tun_open_v2", i, [c.c_char_p, p, sz]),
        ("l3ap2_tun_read", i, [i, p, sz]),
        ("l3ap2_tun_write", i, [i, c.c_char_p, sz]),
        ("l3ap2_tun_close", None, [i]),
    )
    for name, res, args in sigs:
        fn = getattr(dll, name)
        fn.restype = res
        fn.argtypes = args

    # Keep the existing Python signatures while deriving capacities from the
    # actual owning objects. Raw pointers must use the explicit v2 exports.
    def session_init_auth(session, psk, sid, is_server):
        if not dll.l3ap2_session_init_auth_v2(
            session, psk, _buffer_nbytes(psk), sid, _buffer_nbytes(sid), is_server
        ):
            raise ValueError("invalid session or authentication buffer size")

    def send_ip(session, ip, length, now, out_frames):
        if length < 0 or length > _buffer_nbytes(ip):
            return 0
        capacity = _buffer_nbytes(out_frames, writable=True) // c.sizeof(Frame)
        address = c.cast(out_frames, c.c_void_p).value
        if address is not None and address % c.alignment(Frame):
            return 0
        return dll.l3ap2_send_ip_v2(
            session, ip, length, now, out_frames, capacity
        )

    def gate_create(psk, tunnel_path):
        return dll.l3ap2_gate_create_v2(psk, _buffer_nbytes(psk), tunnel_path)

    def gate_inspect(gate, method, protocol, path, cookie, now, sid, lane, epoch, is_new):
        return dll.l3ap2_gate_inspect_v2(
            gate, method, protocol, path, cookie, now, sid, _buffer_nbytes(sid, writable=True), lane, epoch, is_new
        )

    def issue_cookie(psk, sid, lane, epoch, timestamp, nonce, output, max_len):
        if max_len < 0 or max_len > _buffer_nbytes(output, writable=True):
            return 0
        return dll.l3ap2_issue_cookie_v2(
            psk, _buffer_nbytes(psk), sid, _buffer_nbytes(sid), lane, epoch, timestamp,
            nonce, _buffer_nbytes(nonce), output, max_len
        )

    def tun_open(hint, out_name):
        return dll.l3ap2_tun_open_v2(hint, out_name, _buffer_nbytes(out_name, writable=True))

    dll.l3ap2_session_init_auth = session_init_auth
    dll.l3ap2_send_ip = send_ip
    dll.l3ap2_gate_create = gate_create
    dll.l3ap2_gate_inspect = gate_inspect
    dll.l3ap2_issue_cookie = issue_cookie
    dll.l3ap2_tun_open = tun_open
    return dll


def rand_bytes(lib, n):
    buf = (c.c_ubyte * n)()
    if not lib.l3ap2_random_bytes(c.byref(buf), n):
        raise RuntimeError("CSPRNG failed")
    return bytes(buf)


def issue_cookie(lib, psk, sid, lane, epoch, ts_sec, nonce=None):
    if nonce is None:
        nonce = rand_bytes(lib, NONCE_LEN)
    out = c.create_string_buffer(80)
    n = lib.l3ap2_issue_cookie(psk, sid, lane, epoch, ts_sec, nonce, out, 80)
    if n <= 0:
        raise RuntimeError("cookie issue failed")
    return f"__Host-sid={out.value.decode('ascii')}"


def encode_varint(v):
    if v < 64:
        return bytes([v])
    if v < 16384:
        return (0x4000 | v).to_bytes(2, "big")
    if v < 1073741824:
        return (0x80000000 | v).to_bytes(4, "big")
    raise ValueError("varint too large")


def decode_varint(buf, off):
    if off >= len(buf):
        return None, off
    first = buf[off]
    prefix = first >> 6
    length = 1 << prefix
    if off + length > len(buf):
        return None, off
    val = int.from_bytes(buf[off : off + length], "big") & ((1 << (8 * length - 2)) - 1)
    return val, off + length


def encode_datagram_capsule(payload):
    """RFC 9297 DATAGRAM capsule (type 0x00) for h2 TCP fallback."""
    return b"\x00" + encode_varint(len(payload)) + payload


def decode_capsules(buf):
    """Extracts all complete DATAGRAM capsules and returns (frames, leftover_bytes)."""
    frames = []
    pos = 0
    while pos < len(buf):
        ctype, next_pos = decode_varint(buf, pos)
        if ctype is None:
            break
        clen, data_pos = decode_varint(buf, next_pos)
        if clen is None or data_pos + clen > len(buf):
            break
        if ctype == 0:
            frames.append(bytes(buf[data_pos : data_pos + clen]))
        pos = data_pos + clen
    return frames, buf[pos:]


def frame_bytes(f):
    return bytes(f.data[: f.size])
