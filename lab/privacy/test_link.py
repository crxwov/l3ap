import unittest

from h3lab import configs
from link import Access
from service import simulate


class LinkTest(unittest.TestCase):
    def test_fifo(self):
        access = Access(7)
        for side in (0, 1):
            arrivals = [access.arrive(side, i // 10, 1200, 12) for i in range(120)]
            self.assertEqual(sorted(arrivals), arrivals)
            self.assertTrue(all(t >= 12 + i // 10 for i, t in enumerate(arrivals)))

    def test_observer(self):
        r = simulate(
            configs(),
            [4, -1300],
            30,
            [4],
            "native",
            access=Access(1),
            segments=[[4], [150, 1150]],
        )
        self.assertEqual(r["bytes"], 1304)
        self.assertEqual(r["events"][0][0], 0)
        self.assertEqual(r["events"], sorted(r["events"], key=lambda x: x[0]))
        self.assertTrue(min(t for t, x in r["events"] if x < 0) >= 30)
        self.assertEqual(r["events"][-1][0], r["completion"])
