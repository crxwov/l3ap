import unittest

import numpy as np
from transfer import external_scores, flow_weights, sample


class TransferTest(unittest.TestCase):
    def test_quality_filter_and_mixed(self):
        rows = np.array([[0, 1, 1], [1, 1, 1], [1, 2, -1], [2, 1, -1]])
        data = {"udp": rows, "tcp": rows + np.array([3, 0, 0])}
        self.assertEqual(len(sample(data, None, False)), 8)
        self.assertEqual(
            sample(data, "udp", True).tolist(), [rows[i].tolist() for i in [0, 1, 3]]
        )
        self.assertEqual(len(sample(data, "gre", True)), 0)

    def test_equal_weight_by_flow(self):
        np.testing.assert_allclose(flow_weights(np.array([1, 1, 3])), [0.5, 0.5, 1.0])

    def test_duplicates(self):
        a = np.array([[0, 1, 3], [1, 1, 8]])
        b = np.array([[0, 1, 4], [1, 1, 7]])
        result = external_scores(a, b, np.array([0.0, 0.1, 0.9, 1.0]), {(3,), (4,)})
        self.assertEqual(result["overlap"], 2)
        self.assertEqual(result["novel_auc"], 1.0)
        self.assertEqual(result["flow_auc"], 1.0)
