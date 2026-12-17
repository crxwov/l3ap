"""Remove a stop-and-wait assumption for simulated feedback. No packet payloads."""

import json
from collections import deque
from pathlib import Path

from causal import prepare
from h3lab import configs
from link import Access
from robust import profile
from service import simulate


def credits(packets):
    """Charge each empty reverse packet after the preceding data volume arrives."""
    result = []
    previous = None
    for _, n, w, app in packets:
        if not app:
            continue
        positive = n > 0
        if w:
            if previous != positive:
                result.append([])
                previous = positive
                amount = 0
            amount += abs(n) + 2
        else:
            if not result or previous == positive:
                raise ValueError("unassociated control record")
            result[-1].append((amount, abs(n) + 2))
    return result


class Feedback:
    """Track inert datagrams on a lossless, FIFO virtual link only."""

    def __init__(self, sizes, charges):
        self.target = 0
        self.drained = 0
        self.remaining = []
        for n, steps in zip(sizes, charges, strict=True):
            if any(
                not (0 < at <= abs(n) and amount > 0) for at, amount in steps
            ) or steps != sorted(steps, key=lambda k: k[0]):
                raise ValueError("invalid credit")
            self.remaining.append(deque(steps))
            self.target += sum(amount for _, amount in steps)
        self.delivered = [0] * len(sizes)
        self.transit = (deque(), deque())
        self.releases = deque()

    def track(self, sender, flight, amount):
        self.transit[sender].append((flight, amount))

    def arrive(self, receiver, amount, now):
        flight, expected = self.transit[1 - receiver].popleft()
        if amount != expected:
            raise ValueError("FIFO assumption failed")
        if flight is None:
            self.drained += amount
            return False
        self.delivered[flight] += amount
        steps = self.remaining[flight]
        while steps and steps[0][0] <= self.delivered[flight]:
            _, n = steps.popleft()
            self.releases.append((now + 1, receiver, n))
        return True

    def due(self, now):
        charges = [0, 0]
        while self.releases and self.releases[0][0] <= now:
            _, side, n = self.releases.popleft()
            charges[side] += n
        return [(side, n) for side, n in enumerate(charges) if n]

    def done(self):
        return self.drained == self.target


def trial(r):
    packets = r["packets"]
    idx = r["id"]
    app = [n for _, n in r["writes"]]
    rtt, compute = profile(idx, len(app) // 2)
    sizes, work, schedule = prepare(packets, compute, "data")
    charges = credits(packets)
    cfg = configs()

    def run(lengths, events, feedback=None):
        return simulate(
            cfg,
            lengths,
            rtt,
            work,
            "native",
            access=Access(idx),
            schedule=events,
            feedback=feedback,
            observe_until=1000,
        )

    results = {
        "paired_app": run(app, [[(1, abs(n))] for n in app]),
        "paired_data": run(sizes, schedule),
        "concurrent": run(sizes, schedule, Feedback(sizes, charges)),
    }
    expected = sum(abs(n) + 2 for _, n, _, active in packets if active)
    if results["concurrent"]["bytes"] != expected:
        raise ValueError("missing reverse charge")
    return results


def collect():
    sessions = list(
        map(json.loads, Path("../packing/sessions.jsonl").read_text().splitlines())
    )[3200:]
    with Path("overlap.jsonl").open("w") as out:
        for i, r in enumerate(sessions):
            if r["id"] != i + 3200:
                raise ValueError("task index")
            print(
                json.dumps([r["id"], r["kind"], trial(r)], separators=(",", ":")),
                file=out,
            )
            if (i + 1) % 400 == 0:
                print(i + 1, flush=True)


if __name__ == "__main__":
    collect()
