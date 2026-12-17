"""Run the same two-path QUIC fixture using the portable C protocol core."""

import ctypes as c
import sys
from pathlib import Path

from l3ap import trial

U = c.c_uint64
P = c.c_void_p
N = c.c_size_t


class Native:
    def __init__(self, path):
        self.lib = c.CDLL(str(Path(path).resolve()))
        for name, result, args in (
            ("l3_encode", N, [P, N, U, P, N]),
            ("l3_accept", c.c_int, [P, P, N]),
            ("l3_sent", c.c_int, [P, U, U]),
            ("l3_retry", c.c_int, [P, U, U]),
            ("l3_ack", c.c_int, [P, U]),
        ):
            fn = getattr(self.lib, name)
            fn.argtypes = args
            fn.restype = result
        self.rx = (U * 2)()
        self.tx = (U * 67)()
        self.output = {}

    def encode(self, seq, data):
        frame = c.create_string_buffer(1108)
        n = self.lib.l3_encode(frame, len(frame), seq, data, len(data))
        if not n:
            raise ValueError("invalid input")
        return frame.raw[:n]

    def accept(self, frame):
        result = self.lib.l3_accept(self.rx, frame, len(frame))
        if result < 0:
            return None
        if result:
            seq = int.from_bytes(frame[:8], "big")
            if seq in self.output:
                raise ValueError("duplicate delivery")
            self.output[seq] = frame[8:]
        return frame[:8]


if __name__ == "__main__":
    for pair in ((10, 10), (10, 90), (10, None), (40, 40), (None, None)):
        for mode in (False, True):
            result = trial(pair, mode, Native(sys.argv[1]))
            if result != trial(pair, mode):
                raise ValueError((pair, mode, result))
            print(pair, mode, result)
