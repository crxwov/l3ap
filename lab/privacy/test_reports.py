"""Lightweight consistency checks on the published, non-identifying summaries."""

import csv
import json
import unittest
from pathlib import Path


class ReportTests(unittest.TestCase):
    def test_arrival_partitions(self):
        for filename in ("arrivals.json", "residential.json"):
            for group in json.loads(Path(filename).read_text()).values():
                self.assertEqual(group["all"]["flows"], group["selection"]["ok"])
                for key in (
                    "all",
                    "primary",
                    "all_gt100",
                    "primary_gt100",
                    "primary_gt512",
                ):
                    row = group[key]
                    if not row:
                        continue
                    self.assertTrue(
                        row["pairs_wide"] <= row["pairs"] <= row["multi"] <= row["runs"]
                    )
                    self.assertTrue(
                        row["pairs_wide"] <= row["wide"] <= row["split"] <= row["multi"]
                    )
                    self.assertTrue(
                        row["has_wide"]
                        <= row["has_split"]
                        <= row["has_multi"]
                        <= row["flows"]
                    )
                    self.assertTrue(row["split_bytes"] <= row["bytes"])
                    self.assertTrue(row["runs"] <= row["packets"] <= 255 * row["flows"])

    def test_all_comparisons(self):
        for stem, length in (
            ("robust", 80),
            ("causal", 48),
            ("clock", 64),
            ("overlap", 40),
            ("fixed-window", 12),
        ):
            with Path(stem + ".csv").open(newline="") as src:
                rows = list(csv.DictReader(src))
            keys = {
                (r["control"], r["case"], r["observer"], r["period"], r["tasks"])
                for r in rows
            }
            self.assertEqual(len(keys), length)
            self.assertEqual(len(rows), length)
            for r in rows:
                n = int(r["n"])
                self.assertEqual(n, 320)
                self.assertLessEqual(int(r["calibration_fp"]), 3)
                for k in ("hits", "fp", "identical"):
                    self.assertTrue(0 <= int(r[k]) <= n)
                self.assertTrue(0 <= float(r["lo"]) <= float(r["hi"]) <= 1)
                ok = (
                    0.45 <= float(r["auc"]) <= 0.55
                    and int(r["fp"]) <= n * 0.02
                    and int(r["hits"]) <= n * 0.05
                )
                self.assertEqual(r["accepted"], str(ok))

    def test_idle_observation(self):
        with Path("overlap.jsonl").open() as src:
            count = 0
            for idx, _, group in map(json.loads, src):
                self.assertEqual(idx, 3200 + count)
                for trace in group.values():
                    last = trace["completion"]
                    self.assertTrue(all(0 <= t <= last for t, n in trace["events"]))
                    self.assertTrue(all(last <= t <= 1000 for t, n in trace["tail"]))
                    if last >= 1000:
                        self.assertFalse(trace["tail"])
                self.assertLessEqual(
                    group["concurrent"]["response"], group["concurrent"]["completion"]
                )
                count += 1
        self.assertEqual(count, 1600)
