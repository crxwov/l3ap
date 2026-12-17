import io
import json
import unittest

from dataset import extract


class DatasetTest(unittest.TestCase):
    def test_alignment(self):
        rows = [
            {
                "ip_proto": family,
                "x_packets": [
                    {"bytes": str(i + 1), "packets": str(2 if i == 0 else 1)}
                    for i in range(count)
                ],
            }
            for family, count in [("udp", 31), ("tcp", 65), ("udp", 32)]
        ]
        raw = json.dumps(rows, indent=2, separators=(",", ":")).encode()
        for block in (1, 13, 91, 2048, 100000):
            result, summary = extract(io.BytesIO(raw), block)
            self.assertEqual(summary["records"], 128)
            self.assertEqual(summary["packets"], 131)
            self.assertEqual(summary["flows"], 3)
            self.assertEqual(result["tcp"][:, 0].tolist(), [1, 1])
            self.assertEqual(result["tcp"][:, 1].tolist(), [2, 1])
            self.assertEqual(result["tcp"][:, 2].tolist(), [1, 33])
            self.assertEqual(result["udp"].shape, (1, 34))
            self.assertEqual(result["udp"][0, -1], 32)
