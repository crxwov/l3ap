import random
import unittest
from stripe import encode, decode, SIZE, DEPTH, WIDTH, inspect_size


class TestStripe(unittest.TestCase):
    def test_roundtrip(self):
        for size in (0,1,SIZE-1,SIZE,SIZE+1,SIZE*WIDTH, SIZE*WIDTH*DEPTH+1):
            data = random.Random(size).randbytes(size)
            frames = encode(data)
            self.assertEqual(inspect_size(frames),size)
            self.assertEqual(decode(frames[::-1]+frames),data)
            for i in range(len(frames)):
                self.assertEqual(decode(frames[:i]+frames[i+1:]), data)

    def test_bursts(self):
        data = random.Random(42).randbytes(SIZE*WIDTH*DEPTH*2)
        frames = encode(data)
        for i in range(len(frames)-DEPTH+1):
            self.assertEqual(decode(frames[:i]+frames[i+DEPTH:]),data)
        with self.assertRaises(ValueError):
            decode(frames[DEPTH+1:])

    def test_integrity(self):
        a,b = encode(b'a'*4000), encode(b'b'*4000)
        for frames in ([],a[2:],a[:1]+b[1:], [a[0][:-1]]+a[1:]):
            with self.assertRaises(ValueError):
                decode(frames)


    def test_short_tail(self):
        data = bytes(SIZE*WIDTH*DEPTH+1)
        frames = encode(data)
        for i in range(len(frames)-DEPTH+1):
            self.assertEqual(decode(frames[:i]+frames[i+DEPTH:]),data)
