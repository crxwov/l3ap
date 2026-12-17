"""Post hoc controls: original messages and equal-volume synthetic pairs."""
import json
from pathlib import Path
from pull import evaluate, frames

rows = list(map(json.loads, Path('workloads.jsonl').read_text().splitlines()))
paired = []
for i in range(0, len(rows), 2):
    a, b = rows[i][2][:4], rows[i+1][2][:4]
    # Two requests and two responses. Only the split differs within each pair.
    for label, src in [('A', a), ('B', b)]:
        paired.append((len(paired), label, src[:2] + [
            a[j] + b[j] - src[j] for j in (0, 1)]))
base = [frames(m, 'push') for _,_,m in paired]
from pull import classify, recover
report = dict(unframed_correct=classify(rows, [m for _,_,m in rows]))
for mode in ('push', 'pull', 'grant'):
    report[mode] = evaluate(paired, mode, base)['correct']
    assert all(recover(frames(m,mode)) == m for _,_,m in paired)
Path('controls.json').write_text(json.dumps(report,indent=2))
print(report)
