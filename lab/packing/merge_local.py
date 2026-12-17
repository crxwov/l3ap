"""Join the four isolated runs after verifying all session IDs."""
from pathlib import Path
import json
from collections import Counter
import hashlib

rows={}
for worker in range(4):
    p=Path(f"validated_sessions_{worker}.part")
    batch=p.read_text().splitlines()
    extra=Path(f"resumed_sessions_{worker}.part")
    if extra.exists():
        continuation=extra.read_text().splitlines()
        # The interrupted group hit the initial three-attempt cap.
        first=json.loads(continuation[0])
        first['retries']+=3
        continuation[0]=json.dumps(first,separators=(',',':'))
        print(worker,first['id'],len(continuation))
        batch+=continuation
    ids=[]
    for line in batch:
        record=json.loads(line)
        i=record['id']
        ids.append(i)
        assert i not in rows
        assert len(record['arms'])==17
        rows[i]=line
    assert ids==list(range(worker,4800,4))
assert len(rows)==4800
target=Path("native_sessions.jsonl")
joined='\n'.join(rows[i] for i in range(4800))+'\n'
if target.exists():
    assert target.read_text()==joined
else:
    target.write_text(joined)
print(Counter(json.loads(v)['retries'] for v in rows.values()))
print(hashlib.sha256(target.read_bytes()).hexdigest())
