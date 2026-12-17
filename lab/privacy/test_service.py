import unittest

from h3lab import configs
from service import conditions, simulate


class ServiceTest(unittest.TestCase):
    def test_delivery(self):
        for rtt in (10, 80):
            for mode in ("native", "delegate10", "delegate40", "envelope", "post"):
                r = simulate(configs(), [4, -1, 1101, -48000], rtt, [5, 9], mode)
                self.assertEqual(r["bytes"], 49106)
                self.assertLessEqual(max(abs(n) for t, n in r["events"]), 1200)
                self.assertGreaterEqual(r["completion"], 3 * rtt)
                self.assertGreater(len(r["events"]), 5)

    def test_causality(self):
        c = configs()
        times = [
            simulate(c, [20, -30], 20, [1], m)["completion"]
            for m in ("native", "delegate10", "delegate40")
        ]
        self.assertEqual([x - times[0] for x in times], [0, 10, 40])
        self.assertEqual(conditions(5, 3), conditions(5, 3))

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            simulate(configs(), [13, 14], 40, [2], "post")

    def test_downstream_is_observed_at_client(self):
        r = simulate(configs(), [4, -1000], 40, [20], "native")
        self.assertGreaterEqual(min(t for t, x in r["events"] if x < 0), 40)
        self.assertEqual(r["events"][-1][0], r["completion"])
