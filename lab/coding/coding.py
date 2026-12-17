"""Reference model. Inputs are complete data units, outputs are simulated erasure symbols."""

from functools import lru_cache, reduce
from operator import xor


def allocation(cap, size):
    """Last (largest) carrier holds parity. Others hold disjoint data."""
    assert list(cap) == sorted(cap) and size > 0
    if sum(cap[:-1]) < size:
        return None
    lo, hi = 1, cap[-1]
    while lo < hi:
        mid = (lo + hi) // 2
        if sum(min(c, mid) for c in cap[:-1]) >= size:
            hi = mid
        else:
            lo = mid + 1
    lengths = []
    for c in cap[:-1]:
        take = min(c, lo, size)
        lengths.append(take)
        size -= take
    assert size == 0 and max(lengths) == lo
    return tuple(lengths + [lo])


def parity(parts):
    value = reduce(xor, (int.from_bytes(p, "little") for p in parts), 0)
    return value.to_bytes(max(map(len, parts)), "little")


def encode(raw, k, tails):
    data = b"".join(len(p).to_bytes(2, "big") + p for p in raw[k:])
    assert sum(tails[:-1]) == len(data)
    chunks = []
    pos = 0
    for length in tails[:-1]:
        chunks.append(data[pos : pos + length])
        pos += length
    chunks.append(parity(chunks))
    return [(raw[i], chunks[i], len(data)) for i in range(k)]


def decode(batch):
    assert batch.count(None) <= 1
    total = next(x[2] for x in batch if x)
    shards = [x[1] if x else b"" for x in batch]
    if None in batch[:-1]:
        i = batch.index(None)
        length = total - sum(map(len, shards[:-1]))
        shards[i] = parity(shards)[:length]
    stream = b"".join(shards[:-1])
    recovered = [x[0] if x else None for x in batch]
    assert len(stream) == total
    while stream:
        n = int.from_bytes(stream[:2], "big")
        assert 0 < n <= len(stream) - 2
        recovered.append(stream[2 : 2 + n])
        stream = stream[2 + n :]
    return recovered


def wire(group, h):
    main, other, tails = group
    if not tails:
        return [h + sum(main) + 2 * len(main)]
    return [h + 8 + n + t for n, t in zip(main, tails)]


@lru_cache(maxsize=50000)
def candidate(values, h, mode):
    if len(values) == 1:
        return (values, (), ())
    if mode == "plain":
        if sum(values) + 2 * len(values) + h <= 1500:
            return (values, (), ())
        return None
    best = None
    lowest = sum(values) + len(values) * (2 + h)
    order = sorted(values, reverse=True)
    for k in range(2, len(values)):
        a, b = tuple(order[:k]), tuple(order[k:])
        demand = sum(b) + 2 * len(b)
        if sum(a) + demand + k * (h + 8) >= lowest:
            continue
        tails = allocation([1500 - h - 8 - n for n in a], demand)
        if mode == "copy":
            eligible = sum(1500 - h - 8 - n >= demand for n in a)
            tails = (0,) * (k - 2) + (demand, demand) if eligible >= 2 else None
        if tails:
            group = (a, b, tails)
            cost = sum(wire(group, h))
            if cost < lowest:
                best, lowest = group, cost
    return best


@lru_cache(maxsize=30000)
def solve(seq, h, mode):
    # Optimal only over contiguous groups up to 12 with largest units as anchors.
    dp = [(0, ())]
    for end in range(1, len(seq) + 1):
        choice = None
        for start in range(end - 1, max(-1, end - 13), -1):
            g = candidate(seq[start:end], h, mode)
            if g:
                score = dp[start][0] + sum(wire(g, h))
                if choice is None or score < choice[0]:
                    choice = (score, dp[start][1] + (g,))
        dp.append(choice)
    return dp[-1][1]


def blocks(sizes, h, mode):
    assert all(0 < n <= 1500 - h - 8 for n in sizes)
    if mode == "raw":
        return tuple(((n,), (), ()) for n in sizes)
    return solve(tuple(sizes), h, mode)
