"""Offline file erasure model. No sockets or confidentiality."""
from functools import reduce
from operator import xor
from hashlib import sha256
from struct import Struct
from zlib import crc32

WIDTH, DEPTH, SIZE = 8, 8, 1200
HEADER = Struct('!32sQIB')
CRC = Struct('!I')


def parity(parts):
    # Reused from the L3AP lab coding.py model.
    value = reduce(xor, (int.from_bytes(p, "little") for p in parts), 0)
    return value.to_bytes(max(map(len, parts)), "little")


def groups(size):
    return max(1, (size + SIZE*WIDTH - 1) // (SIZE*WIDTH))


def encode(data, interleave=True):
    digest = sha256(data).digest()
    frames = []
    start = 0
    total = groups(len(data))
    while start < total:
        # Keep a partial final group with at least eight full groups if available.
        full = len(data) // (WIDTH*SIZE)
        end = total if full-start < 2*DEPTH else start+DEPTH
        rows = []
        for g in range(start, end):
            offset = g*WIDTH*SIZE
            parts = [data[i:i+SIZE] for i in range(offset, min(len(data), offset+WIDTH*SIZE), SIZE)] or [b'']
            row = []
            for slot, part in enumerate(parts + [parity(parts)]):
                body = HEADER.pack(digest, len(data), g, slot) + part
                row.append(body + CRC.pack(crc32(body)))
            rows.append(row)
        start = end
        if interleave:
            frames.extend(row[s] for s in range(WIDTH+1) for row in rows if s < len(row))
        else:
            frames.extend(f for row in rows for f in row)
    return frames


def decode(frames):
    rows = {}
    identity = None
    for frame in frames:
        body = frame[:-CRC.size]
        if len(body) < HEADER.size or frame[-CRC.size:] != CRC.pack(crc32(body)):
            raise ValueError('bad frame')
        digest, size, g, slot = HEADER.unpack_from(body)
        if identity is None:
            identity = digest, size
        if identity != (digest, size) or g >= groups(size):
            raise ValueError('unexpected file or group')
        length = min(WIDTH*SIZE, size-g*WIDTH*SIZE)
        count = max(1, (length+SIZE-1)//SIZE)
        part = body[HEADER.size:]
        expected = min(SIZE, length if slot == count else length-slot*SIZE)
        if slot > count or len(part) != expected:
            raise ValueError('bad slot or length')
        if rows.setdefault(g, {}).setdefault(slot, part) != part:
            raise ValueError('conflicting duplicate')
    if not identity or len(rows) != groups(size):
        raise ValueError('missing group')
    out = bytearray()
    for g in range(len(rows)):
        row = rows[g]
        length = min(WIDTH*SIZE, size-len(out))
        count = max(1, (length+SIZE-1)//SIZE)
        if len(row) < count:
            raise ValueError('multiple losses in group')
        for s in range(count):
            if s not in row:
                row[s] = parity(row.values())[:min(SIZE,length-s*SIZE)]
            out.extend(row[s])
    if len(out) != size or sha256(out).digest() != digest:
        raise ValueError('file mismatch')
    return bytes(out)


def inspect_size(frames):
    """Infer original byte count from intact interleaved lengths alone."""
    lengths = [len(f)-HEADER.size-CRC.size for f in frames]
    n = len(lengths)
    count = n - (n+WIDTH)//(WIDTH+1)
    return (count-1)*SIZE + min(lengths)
