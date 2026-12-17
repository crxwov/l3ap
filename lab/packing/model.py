"""Length-only offline replay. No sockets, cryptography, filters or endpoint identifiers."""

import itertools
import random

MSS, IP_TCP, TLS, LIMIT = 1448, 52, 22, 16384
HOLD = 1000  # microseconds
NAMES = ("packet", "pack", "pad", "pad_delay", "pack_matched")


def plan(n):
    """The record planner only sees aggregate byte demand."""
    return [LIMIT] * (n // LIMIT) + ([n % LIMIT] if n % LIMIT else [])


def frames(lengths):
    # Two uint16 fields: actual length and extra byte count.
    return [n + 4 for n in lengths]


def tls(n):
    for payload in plan(n):
        size = payload + TLS
        while size:
            data = min(size, MSS)
            yield data + IP_TCP
            size -= data


def group_cost(records):
    return sum(sum(tls(n)) for n in records)


def matched_records(n, budget):
    """Solve exact IP byte cost for a batch. No access to its packet boundaries."""
    segments = (budget + 1499) // 1500
    for count in range((segments + 11) // 12, segments + 1):
        content = budget - IP_TCP * segments - TLS * count
        if content < n:
            break
        q, r = divmod(segments, count)
        sizes = [q + 1] * r + [q] * (count - r)
        low = [max(1, (k - 1) * MSS + 1 - TLS) for k in sizes]
        remaining = content - sum(low)
        if remaining < 0:
            continue
        for i, k in enumerate(sizes):
            take = min(remaining, min(LIMIT, k * MSS - TLS) - low[i])
            low[i] += take
            remaining -= take
        if remaining == 0:
            return low
    raise ValueError((n, budget))


def emit(out, t, direction, lengths):
    for n in lengths:
        out.extend((t, direction * size) for size in tls(n))


def direct(row):
    packets = []
    for t, n in row["writes"]:
        emit(packets, t, 1 if n > 0 else -1, [abs(n)])
    return packets


def native(row):
    return [(t, n) for t, n, payload, app in row["packets"] if payload and app]


def groups(events):
    # Offline directional runs. Each run has an independent 1 ms collection budget.
    i = 0
    while i < len(events):
        t, n = events[i]
        j = i + 1
        while j < len(events) and events[j][0] <= t + HOLD and events[j][1] * n > 0:
            j += 1
        yield events[i:j]
        i = j


def schedule(row, phase):
    events = [
        (t, n)
        for t, n, payload, app in row["packets"]
        if phase == "full" or (app and (phase == "body" or payload))
    ]
    rng = random.Random(3109 + row["id"])
    packets = {name: [] for name in NAMES}
    no_wait = [0] * len(events)
    waits = []

    def append(out, t, direction, lengths):
        out.extend((t, direction * n) for n in lengths)

    for group in groups(events):
        due = group[0][0] + HOLD
        direction = 1 if group[0][1] > 0 else -1
        base = frames([abs(n) for t, n in group])
        padded = [n + rng.randint(0, n // 10) for n in base]
        for (t, _), n, p in zip(group, base, padded):
            append(packets["packet"], t, direction, [n])
            append(packets["pad"], t, direction, [p])
            waits.append(due - t)
        append(packets["pad_delay"], due, direction, padded)
        total = sum(base)
        append(packets["pack"], due, direction, plan(total))
        matched = matched_records(total, group_cost(padded))
        append(packets["pack_matched"], due, direction, matched)
    return packets, no_wait, waits


def arms(row, phase):
    records, no_wait, waits = schedule(row, phase)
    packets = {name: [] for name in NAMES}
    for name in NAMES:
        for t, n in records[name]:
            emit(packets[name], t, 1 if n > 0 else -1, [abs(n)])
    return {
        name: (
            seq,
            no_wait if name in ("packet", "pad") else waits,
            sum(abs(n) for _, n in seq),
        )
        for name, seq in packets.items()
    }


def summaries(items):
    if not items:
        return [0] * 5
    return [len(items), sum(items), min(items), max(items), sum(items) / len(items)]


def features(seq):
    # Only signed lengths and relative times. Do not feed counters from the simulator.
    lengths = [n for _, n in seq]
    gaps = [t - s for (s, _), (t, _) in itertools.pairwise(seq)]
    bursts = []
    for n in lengths:
        if bursts and bursts[-1] * n > 0:
            bursts[-1] += n
        else:
            bursts.append(n)
    out = (lengths[:16] + [0] * 16)[:16] + (gaps[:12] + [0] * 12)[:12]
    for sign in [1, -1]:
        out += summaries([sign * n for n in lengths if n * sign > 0])
        out += summaries([sign * n for n in bursts if n * sign > 0])
    return (
        out
        + summaries(gaps)
        + [len(bursts), lengths.count(1500) + lengths.count(-1500)]
    )
