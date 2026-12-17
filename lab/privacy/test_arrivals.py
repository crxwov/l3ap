import io
import unittest

from arrivals import digest, prefix, record, reduce_flows, usb_prefixes


class ArrivalsTest(unittest.TestCase):
    def test_runs_and_bytes(self):
        rows = [(0, 100), (0, 420), (2, 350), (6, -50), (8, 270), (9, 320)]
        a = digest(rows)
        self.assertEqual((a["runs"], a["multi"], a["split"], a["wide"]), (3, 2, 2, 1))
        self.assertEqual(a["split_bytes"], 1460)
        self.assertEqual(a["bytes"], 1510)
        self.assertEqual(a["has_split"], 1)
        self.assertEqual(digest([(0, -1)])["multi"], 0)

    def test_do_not_squash_time(self):
        a, b = {}, {}
        samples = [(0, 500), (4, 40), (7, -36), (8, 600)]
        record(a, samples)
        record(b, [(t, v) for t, v in samples if abs(v) > 100])
        self.assertEqual(a["runs"], 3)
        self.assertEqual(b["wide"], 1)
        self.assertEqual(b["bytes"], 1100)

    def test_flow_and_prefix_boundary(self):
        data = b"\n".join(
            [
                b'{"ip_proto": "tcp",',
                b'{"bytes":"123","packets":"1","timestamp_start":"2025-01-01 10:11:12.000004"},',
                b'{"bytes":"-321","packets":"1","timestamp_start":"2025-01-01 10:11:12.005006"}',
                b"}",
                b'{"ip_proto":"udp",',
                b'{"bytes":"101","packets":"7","timestamp_start":"2025-01-01 10:11:12.000004"}',
                b"}",
                b'{"ip_proto":"tcp",',
                b'{"bytes":"101","packets":"2","timestamp_start":"2025-01-01 10:11:12.000004"}',
                b"}",
            ]
        )
        for size in (1, 9, 92, 1024):
            groups = list(usb_prefixes(io.BytesIO(data), block=size))
            self.assertEqual(len(groups), 2)
            self.assertEqual(groups[0][0], "ok")
            self.assertEqual(groups[1][0], "aggregate")
            self.assertEqual(groups[0][1][1][0] - groups[0][1][0][0], 5)
            self.assertEqual([x for _, x in groups[0][1]], [123, -321])

    def test_primary_selection(self):
        rows = [(i, x) for i, x in enumerate([580, 640, -650, -710] * 8)]
        r = reduce_flows(
            [
                ("ok", rows),
                ("ok", rows[:31]),
                ("ok", [(0, 128)] * 64),
                ("aggregate", []),
            ]
        )
        self.assertEqual(r["primary_gt512"]["pairs"], 16)
        self.assertEqual(r["primary_gt512"]["pairs_wide"], 0)
        self.assertEqual(r["primary_gt512"]["flows"], 1)
        self.assertEqual(r["selection"], {"aggregate": 1, "ok": 3})
        self.assertEqual(r["all"]["flows"], 3)
        self.assertEqual(r["primary"]["has_wide"], 0)

    def test_midnight_and_bad_order(self):
        dates = [b"2025-01-01 23:59:59.999000", b"2025-01-02 00:00:00.001000"]
        reason, rows = prefix([b"20", b"-15"], [b"1", b"1"], dates)
        self.assertEqual(reason, "ok")
        self.assertEqual(rows[1][0] - rows[0][0], 2)
        self.assertEqual(prefix([b"20", b"-15"], [b"1", b"1"], dates[::-1])[0], "order")
