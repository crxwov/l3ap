import unittest

from evidence import dependence, paired, parse_tables, summarize


def section(node, columns, rows):
    return (
        f"### → exit node {node}\n| Strategy | "
        + " | ".join(columns)
        + " |\n"
        + "\n".join(
            "| "
            + label
            + " | "
            + " | ".join("✅ 41ms" if ok else "❌ —" for ok in statuses)
            + " |"
            for label, statuses in rows
        )
        + "\n"
    )


class EvidenceTest(unittest.TestCase):
    def test_pair_by_name_not_column_and_exclude_self(self):
        a = section(
            "A", ["isp", "another"], [("REALITY Protocol", [1, 0]), ("x", [1, 0])]
        )
        b = section(
            "N",
            ["another", "isp"],
            [("x", [1, 0]), ("REALITY Protocol", [0, 0]), ("y", [0, 1])],
        )
        rows = list(paired("2026-01-01", parse_tables(a + b)))
        self.assertEqual(len(rows), 2)
        self.assertEqual(sum(r["successes"] for r in rows), 1)
        self.assertEqual(sum(r["both_live"] for r in rows), 1)
        self.assertFalse(any(r["common"] for r in rows))
        self.assertEqual(summarize(rows)["fraction_by_day"], 0.5)

    def test_missing_is_unknown(self):
        a = section("A", ["a"], [("REALITY Protocol", [1])])
        b = section("N", ["b"], [("REALITY Protocol", [1])])
        self.assertEqual(list(paired("day", parse_tables(a + b))), [])
        self.assertEqual(summarize([])["fraction_by_day"], None)

    def test_bad_labels(self):
        a = section("A", ["a"], [("REALITY Protocol", [1]), ("REALITY Protocol", [0])])
        with self.assertRaises(ValueError):
            parse_tables(a)

    def test_runs_break_on_missing_day_and_reversal(self):
        rows = [
            {
                "day": "2026-01-0" + str(d),
                "provider": "test",
                "pattern": (v, not v),
                "successes": 1,
            }
            for d, v in [(1, True), (2, True), (4, True), (5, False)]
        ]
        self.assertEqual(dependence(rows)["discordant_runs"], 3)
        self.assertEqual(dependence(rows)["orientation_counts"], [1, 3])
