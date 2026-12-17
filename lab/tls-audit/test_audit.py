import unittest
from records import records, h2_messages, context, exchange

class Checks(unittest.TestCase):
    def test_truncated(self):
        with self.assertRaises(ValueError):
            records(b'\x17\x03\x03\x00\x02x')
    def test_exchange(self):
        ctx = context(False)
        msgs = [(1,b'123'),(-1,b'a'*40000)]
        trace = exchange(ctx,msgs)
        self.assertTrue(len(trace)>len(msgs))
        self.assertTrue(all(x for x in records(trace[-1][1])))
    def test_http(self):
        self.assertTrue(h2_messages([20000,-43000]*6))
