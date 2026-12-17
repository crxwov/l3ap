import itertools
import unittest
from bound import minimum

def brute(rows,d):
    schedules=[]
    for row in rows:
        options=set()
        for times in itertools.product(*(range(t,t+d+1) for t,n in row for _ in range(n))):
            options.add(tuple(times.count(t) for t in range(3+d)))
        schedules.append(options)
    return min(sum(map(max,zip(*s))) for s in itertools.product(*schedules))

class Check(unittest.TestCase):
    def test_exact(self):
        rows=[[(t,1) for t in range(3) if mask>>t&1] for mask in range(8)]
        for group in itertools.combinations_with_replacement(rows,3):
            for delay in range(3):
                self.assertEqual(minimum(group,delay),brute(group,delay))

    def test_counts(self):
        self.assertEqual(minimum([[(0,5),(0,7)],[(1,9)],[]],1),12)
        self.assertEqual(minimum([[(0,5),(2,7)],[(1,9)],[]],0),21)
        self.assertEqual(minimum([[(0,5),(2,7)],[(1,9)],[]],1),12)
