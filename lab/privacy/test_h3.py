import unittest

from h3lab import configs, run


class H3Test(unittest.TestCase):
    def test_application_checks_bytes(self):
        cfg = configs()
        for sizes in ([2, -1], [1100, -1101, 2201, -45000], [3000, -5] * 3):
            for mode in ("post", "get", "split", "app", "proxy"):
                record = run(cfg, sizes, mode)
                self.assertGreater(len(record["payload"]), 0)
                self.assertGreater(len(record["wire"]), len(record["payload"]))
                self.assertEqual(
                    record["verified"],
                    sum(abs(x) for x in sizes if mode != "get" or x < 0),
                )
                self.assertTrue(all(0 < abs(n) <= 1200 for n in record["wire"]))

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            run(configs(), [10, -20], "invalid")
