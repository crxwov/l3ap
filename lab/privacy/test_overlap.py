import unittest

from causal import prepare
from h3lab import configs
from link import Access
from overlap import Feedback, credits
from service import simulate


class OverlapTest(unittest.TestCase):
    def setUp(self):
        self.rows = [
            [0, 444, 390, 1],
            [50, -54, 0, 1],
            [2500, 1020, 970, 1],
            [2600, -52, 0, 1],
            [3000, -350, 298, 1],
            [3100, 52, 0, 1],
        ]
        self.sizes, self.work, self.schedule = prepare(self.rows, [15], "data")
        self.charges = credits(self.rows)

    def test_arrival_credit(self):
        self.assertEqual(self.charges, [[(446, 56), (1468, 54)], [(352, 54)]])
        c = Feedback(self.sizes, self.charges)
        c.track(0, 0, 400)
        self.assertTrue(c.arrive(1, 400, 0))
        self.assertEqual(c.due(3), [])
        c.track(0, 0, 46)
        self.assertTrue(c.arrive(1, 46, 3))
        self.assertEqual(c.due(3), [])
        self.assertEqual(c.due(4), [(1, 56)])
        c.track(1, None, 56)
        self.assertFalse(c.arrive(0, 56, 41))
        self.assertEqual(c.drained, 56)

    def test_match(self):
        c = Feedback(self.sizes, self.charges)
        r = simulate(
            configs(),
            self.sizes,
            40,
            self.work,
            "native",
            access=Access(4),
            schedule=self.schedule,
            feedback=c,
        )
        self.assertEqual(r["bytes"], sum(abs(row[1]) + 2 for row in self.rows))
        self.assertLess(r["response"], r["completion"])
        self.assertEqual(c.drained, 164)

    def test_empty(self):
        cfg = configs()
        args = (cfg, self.sizes, 44, self.work, "native")
        r = simulate(*args, schedule=self.schedule)
        s = simulate(
            *args, schedule=self.schedule, feedback=Feedback(self.sizes, [[], []])
        )
        self.assertEqual(s.pop("response"), r["completion"])
        self.assertEqual(s, r)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            credits([[0, 40, 0, 1]])
        with self.assertRaises(ValueError):
            Feedback(self.sizes, [[(1469, 40)], []])
        with self.assertRaises(ValueError):
            Feedback(self.sizes, [[(10, 0)], []])

    def test_idle_timers_do_not_change_exchange(self):
        cfg = configs()
        args = (cfg, [96, -145], 40, [6], "native")
        first = simulate(*args)
        second = simulate(*args, observe_until=1000)
        tail = second.pop("tail")
        self.assertEqual(second, first)
        self.assertTrue(tail)
        self.assertTrue(all(first["completion"] <= t <= 1000 for t, n in tail))
        short = simulate(*args, observe_until=5)
        self.assertEqual(short.pop("tail"), [])
        self.assertEqual(short, first)
