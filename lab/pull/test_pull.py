import unittest
from pull import frames, recover, elapsed

class TestPull(unittest.TestCase):
    def test_roundtrip(self):
        for mode in ('push','pull','grant'):
            for n in (1,1199,1200,1201,2400,2401,90000):
                original=[n,-1,n,-n]
                self.assertEqual(recover(frames(original,mode)),original)

    def test_latency(self):
        for n in (1,1200,1201):
            t=lambda m:elapsed(frames([n],m),40)
            self.assertAlmostEqual(t('pull')-t('push'),40+128*8/20000)
            self.assertAlmostEqual(t('grant')-t('push'),0 if n<=1200 else 40+64*8/20000)
