import itertools
import json
import unittest
from pathlib import Path

import numpy as np

from evaluate import cutoff, paired
from model import (
    arms,
    direct,
    features,
    frames,
    group_cost,
    groups,
    matched_records,
    plan,
    schedule,
    tls,
)
from run_lab import source_for_replay
from validate import recalibrate


class Test(unittest.TestCase):
    def test_records(self):
        self.assertEqual(list(tls(1426)), [1500])
        self.assertEqual(list(tls(1427)), [1500, 53])
        self.assertEqual(sum(tls(16385)), 16385 + 2 * 22 + 13 * 52)

    def test_matched(self):
        for size in range(80, 12500, 7):
            budget = group_cost([size, 244, 154])
            split = matched_records(size + 398, budget)
            self.assertEqual(group_cost(split), budget)
            self.assertGreaterEqual(sum(split), size + 398)
            self.assertTrue(all(0 < x <= 16384 for x in split))

    def test_blind_planner(self):
        self.assertEqual(plan(3100), [3100])
        self.assertEqual(plan(22000), [16384, 5616])
        self.assertEqual(sum(frames([205, 500])), 713)

    def test_replay(self):
        for line in Path("pilot.jsonl").read_text().splitlines():
            row = json.loads(line)
            for phase in ("full", "body", "data"):
                replay = arms(row, phase)
                self.assertEqual(replay["pad_delay"][1], replay["pack_matched"][1])
                self.assertEqual(replay["pad"][2], replay["pack_matched"][2])
                for packets, waits, total in replay.values():
                    self.assertTrue(all(0 < abs(n) <= 1500 for t, n in packets))
                    self.assertTrue(
                        all(t <= s for (t, n), (s, m) in itertools.pairwise(packets))
                    )
                    self.assertEqual(sum(abs(n) for t, n in packets), total)
                    self.assertTrue(all(0 <= delay <= 1000 for delay in waits))
                    self.assertEqual(len(features(packets)), len(features(direct(row))))

    def test_direction_and_deadline(self):
        events = [(100, 120), (1100, 100), (1101, 60), (1102, -60), (1103, 70)]
        self.assertEqual(
            list(groups(events)), [events[:2], events[2:3], events[3:4], events[4:]]
        )

    def test_paired_statistics(self):
        a = np.array([True, False, True, True])
        b = np.array([True, False, False, True])
        self.assertEqual(paired(a, b)["benefit"], 0.25)
        self.assertEqual(paired(a, b)["only_pad"], 1)
        cases = (np.arange(100), np.arange(100))
        self.assertEqual(recalibrate(cases, cases), [0.0, 0.0])

    def test_capture_schema(self):
        for line in Path("pilot.jsonl").read_text().splitlines():
            item = json.loads(line)
            self.assertEqual(set(item), {"id", "writes", "kind", "packets"})
            self.assertTrue(all(len(p) == 4 for p in item["packets"]))
            for phase in ("full", "body", "data"):
                records, _, _ = schedule(item, phase)
                for sign in (-1, 1):

                    def total(arm, sign=sign, records=records):
                        return sum(abs(n) for t, n in records[arm] if n * sign > 0)

                    self.assertEqual(total("packet"), total("pack"))
                    self.assertGreaterEqual(total("pack_matched"), total("pack"))

    def test_replay_source_compiles(self):
        src = Path("capture.py").read_text()
        for audit in (True, False):
            compiled = source_for_replay(src, ["{}"], audit)
            self.assertIn("isolate()", compiled)

    def test_strict_calibration(self):
        self.assertEqual(cutoff([0.1] * 99 + [0.9]), 0.1)
        self.assertEqual(cutoff([0.1] * 98 + [0.9] * 2), 0.9)


if __name__ == "__main__":
    unittest.main()
