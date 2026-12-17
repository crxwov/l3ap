"""Lossless FIFO link sensitivity study. All clocks are virtual milliseconds."""

import random
from math import ceil


class Access:
    def __init__(self, seed):
        rng = random.Random(92007 + seed)
        self.rates = (rng.choice((5, 10, 20)), rng.choice((20, 50, 100)))
        self.limit = rng.choice((2, 6, 12))
        self.done = [0.0, 0.0]
        self.latest = [0, 0]
        self.random = [random.Random(rng.getrandbits(64)) for _ in range(2)]

    def arrive(self, side, now, size, one_way):
        service = size * 8 / (self.rates[side] * 1000)
        self.done[side] = max(now, self.done[side]) + service
        wait = self.random[side].randint(0, self.limit)
        arrival = ceil(self.done[side] + one_way + wait)
        self.latest[side] = max(arrival, self.latest[side])
        return self.latest[side]
