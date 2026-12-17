import unittest

from residential import unpack


class ResidentialTest(unittest.TestCase):
    def test_padding_and_direction(self):
        record = ("[0,1,1,-1]", "[84,1500,198,-1]", "[0,8,2,-1]", 3)
        self.assertEqual(unpack(*record), ("ok", [(0, 84), (8, -1500), (10, -198)]))

    def test_padding_only_at_end(self):
        record = ([0, -1, 1], [84, -1, 198], [0, -1, 2], 3)
        self.assertEqual(unpack(*record)[0], "invalid")
        self.assertEqual(unpack([0, 1], [550, 230], [0, 20], 1)[0], "invalid")
        self.assertEqual(unpack([0, 1], [0, 230], [0, 20], 2)[0], "invalid")

    def test_truncation(self):
        record = ([0] * 255, [120] * 255, [0] + [1] * 254, 1000)
        code, rows = unpack(*record)
        self.assertEqual(code, "ok")
        self.assertEqual(rows[-1], (254, 120))
