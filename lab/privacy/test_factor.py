import unittest

from factor import partition_bytes


class FactorTest(unittest.TestCase):
    def test_exact(self):
        for total, group in (
            (234, [308]),
            (1470, [1500, 96]),
            (213, [10, 20, 30]),
            (3888, [1500, 1500, 1106]),
        ):
            result = partition_bytes(total, group)
            self.assertEqual(len(result), len(group))
            self.assertEqual(sum(result), total)
            self.assertGreater(min(result), 0)
            self.assertLessEqual(
                max(abs(x - total * y / sum(group)) for x, y in zip(result, group)), 1
            )

    def test_impossible(self):
        with self.assertRaises(ValueError):
            partition_bytes(1, [2, 3])
