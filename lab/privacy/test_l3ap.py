import unittest

from l3ap import Receiver, encode, trial


class ProtocolTest(unittest.TestCase):
    def test_duplicates_and_reordering(self):
        r = Receiver()
        for seq in (3, 1, 2, 3, 1, 80, 2):
            r.accept(encode(seq, b"ok"))
        self.assertEqual(list(r.output), [3, 1, 2, 80])

    def test_limits(self):
        for frame in (b"", bytes(8), bytes(1110)):
            with self.assertRaises(ValueError):
                Receiver().accept(frame)

    def test_slow_path(self):
        self.assertGreaterEqual(trial((10, 90), False)["last_ms"], 90)
        self.assertEqual(trial((10, 90), True)["last_ms"], 35)

    def test_no_extra_on_fast_pair(self):
        self.assertEqual(trial((10, 10), True)["copies"], 0)

    def test_outage(self):
        self.assertEqual(trial((10, None), True)["received"], 12)
        self.assertEqual(trial((10, None), False)["received"], 6)

    def test_expensive_timeout(self):
        self.assertEqual(trial((40, 40), True)["copies"], 12)
