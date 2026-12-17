import unittest

from causal import buckets, prepare
from h3lab import configs
from link import Access
from service import simulate


class CausalTest(unittest.TestCase):
    def test_prefix_independence(self):
        arrivals = [(0, 40), (99, 500), (999, 300), (1000, 1300), (2020, 80)]
        self.assertEqual(buckets(arrivals), [(1, 846), (2, 1302), (3, 82)])
        for tick in range(1, 5):
            prefix = [p for p in arrivals if p[0] < tick * 1000]
            self.assertEqual(
                buckets(prefix), [s for s in buckets(arrivals) if s[0] <= tick]
            )

    def test_order_and_charges(self):
        rows = [
            [0, 444, 390, 1],
            [50, -54, 0, 1],
            [130, -200, 146, 1],
            [140, 52, 0, 1],
            [152, -88, 36, 1],
        ]
        sizes, work, schedule = prepare(rows, [33], "warm")
        self.assertEqual(sum(work), 33)
        self.assertEqual(sum(map(abs, sizes)), sum(abs(x[1]) + 2 for x in rows))
        self.assertEqual(len(work), 2)
        r = simulate(
            configs(), sizes, 40, work, "native", access=Access(2), schedule=schedule
        )
        self.assertEqual(r["bytes"], sum(map(abs, sizes)))

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            buckets([(12, 500), (1, 44)])
        with self.assertRaises(ValueError):
            buckets([(1, 0)])

    def test_symmetric_wait(self):
        cfg = configs()
        args = (cfg, [400, -601, 80], 20, [8], "native")
        s = [[(1, 400)], [(1, 601)], [(1, 80)]]
        a = simulate(*args, schedule=s)
        self.assertEqual(a["bytes"], 1081)
        self.assertGreater(a["completion"], a["events"][-1][0])
        b = simulate(cfg, [400, -601], 20, [8], "native")
        c = simulate(
            cfg, [400, -601], 20, [8], "native", schedule=[[(0, 400)], [(0, 601)]]
        )
        self.assertEqual(b, c)

    def test_invalid_schedule(self):
        args = (configs(), [2, -2], 30, [4], "native")
        for bad in (
            [[(1, 2)]],
            [[(1, 2)], [(1, 3)]],
            [[(1, 2)], [(2, 1), (1, 1)]],
            [[(-1, 2)], [(1, 2)]],
        ):
            with self.assertRaises(ValueError):
                simulate(*args, schedule=bad)
        with self.assertRaises(ValueError):
            simulate(*args, schedule=[[(0, 2)], [(0, 2)]], segments=[[2], [2]])
        with self.assertRaises(ValueError):
            simulate(configs(), [54, -54, 54], 30, [4], "native")
