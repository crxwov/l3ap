import unittest

import numpy as np
from service_score import compare_scores, features, split


class ScoreTest(unittest.TestCase):
    def test_features_do_not_use_private_fields(self):
        a = {"events": [[0, 9], [5, -2], [10, 10]], "completion": 30}
        b = {"events": [[0, 9], [15, -2], [22, 10]], "completion": 50}
        self.assertEqual(features(a, False), features(b, False))
        self.assertNotEqual(features(a, True), features(b, True))
        self.assertEqual(features(a, True), features(dict(a, completion=1000), True))

    def test_tied_cutoff(self):
        null = np.ones(400)
        x = compare_scores(null, null, null)
        self.assertEqual(x["auc"], 0.5)
        self.assertEqual((x["lo"], x["hi"]), (0.5, 0.5))
        self.assertEqual(x["hits"], 0)
        self.assertEqual(x["fp"], 0)

    def test_split(self):
        rows = [[n, "mix" if n % 5 == 4 else "etc", {}] for n in range(1200, 3200)]
        a, b, c, d = split(rows)
        self.assertEqual(list(map(len, [a, b, c, d])), [800, 400, 400, 400])
        self.assertEqual(len(set(a + b + c + d)), 2000)
