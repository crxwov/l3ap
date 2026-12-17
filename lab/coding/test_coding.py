import itertools
import unittest
import random
from study import failure, windows, metrics
from coding import allocation, encode, decode, blocks, wire


class Check(unittest.TestCase):
    def test_exact_cost(self):
        for k in (2, 3, 4):
            for cap in itertools.combinations_with_replacement(range(6), k):
                candidates = list(itertools.product(*(range(v + 1) for v in cap)))
                for size in range(1, 17):
                    optimum = min(
                        (sum(s) for s in candidates if sum(s) - max(s) >= size),
                        default=None,
                    )
                    out = allocation(cap, size)
                    self.assertEqual(None if out is None else sum(out), optimum)

    def test_erasure(self):
        for sizes in (
            [1150] * 3 + [100],
            [800, 900, 1000, 195, 80],
            [62] * 8,
            [100, 100, 100, 33, 27],
            [1300, 1400, 1300, 51],
        ):
            sizes = sorted(sizes, reverse=True)
            for k in range(2, len(sizes)):
                raw = [bytes([i]) * n for i, n in enumerate(sizes)]
                cap = [1432 - n for n in sizes[:k]]
                tails = allocation(cap, sum(n + 2 for n in sizes[k:]))
                if tails is None:
                    continue
                batch = encode(raw, k, tails)
                self.assertEqual(decode(batch), raw)
                for i in range(k):
                    kept = batch.copy()
                    kept[i] = None
                    expected = raw.copy()
                    expected[i] = None
                    self.assertEqual(decode(kept), expected)

    def test_random_bytes(self):
        r = random.Random(13)
        for _ in range(500):
            k = r.randint(2, 9)
            cap = sorted(r.randint(0, 512) for _ in range(k))
            length = r.randint(3, 1800)
            tails = allocation(cap, length)
            if tails:
                items = [r.randbytes(720 - n) for n in cap] + [r.randbytes(length - 2)]
                batch = encode(items, k, tails)
                for i in range(k):
                    kept = batch.copy()
                    kept[i] = None
                    expected = items.copy()
                    expected[i] = None
                    self.assertEqual(decode(kept), expected)

    def test_loss(self):
        for k in range(2, 10):
            for p in (0.01, 0.05):
                prob = sum(
                    p ** sum(lost) * (1 - p) ** (k - sum(lost))
                    for lost in itertools.product((0, 1), repeat=k)
                    if sum(lost) >= 2
                )
                self.assertAlmostEqual(prob, failure(k, p))
        self.assertAlmostEqual(metrics((52,) * 5, 60, "plain")["loss5"], 0.25)

    def test_window(self):
        row = {
            "packets": [(0, 60, 0, 0), (1, -60, 0, 0), (250, 70, 0, 0), (251, 80, 0, 0)]
        }
        self.assertEqual(list(windows(row, 250)), [(60, 70), (80,), (60,)])
        self.assertEqual(len(list(windows(row, 0))), 4)

    def test_budget(self):
        for sizes in ([52] * 15, [60, 1280, 52, 60, 52], [1420] * 12, [450] * 7):
            for mode in ("raw", "plain", "code"):
                groups = blocks(sizes, 60, mode)
                self.assertEqual(sum(sum(a) + sum(b) for a, b, t in groups), sum(sizes))
                for g in groups:
                    self.assertLessEqual(max(wire(g, 60)), 1500)
                self.assertLessEqual(
                    sum(sum(wire(g, 60)) for g in groups), sum(sizes) + 62 * len(sizes)
                )
