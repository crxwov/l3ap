"""Aggregate paired availability, no active measurements.
Data: tiredvpn-measurements, https://github.com/tiredvpn/tiredvpn-measurements (CC BY 4.0).
"""
import zipfile,re,collections,json
from pathlib import Path
import sys
if len(sys.argv) != 2:
    raise SystemExit('Pass the local tiredvpn-measurements archive path. See ../privacy/README.md.')
archive=zipfile.ZipFile(sys.argv[1])
assert archive.comment==b'8d206a6cd555604b048f9c5b6c226602b2bda53d'
counts=collections.Counter()
days=set()
mixed=set()
for name in archive.namelist():
    if not re.search(r'/2026-\d\d-\d\d/report.md$',name):
        continue
    day=name.split('/')[-2]
    days.add(day)
    tables={}
    node=None
    for line in archive.read(name).decode().splitlines():
        if line.startswith('### '):
            node=line.strip()[-1]
            providers=[]
        if not node or not line.startswith('|'):
            continue
        key,*cells=[s.strip() for s in line.strip('|').split('|')]
        if key=='Strategy':
            providers=cells
        if key=='REALITY Protocol':
            assert len(cells)==len(providers)
            for isp,val in zip(providers,cells):
                if val.startswith(('вњ…','вќЊ')):
                    tables.setdefault(isp,{})[node]=val.startswith('вњ…')
    for pair in tables.values():
        if set(pair)!={'A','N'}:
            continue
        counts[sum(pair.values())]+=1
        if sum(pair.values())==1:
            mixed.add(day)
result=dict(reports=len(days),start=min(days),end=max(days),disagreement_dates=len(mixed),
            pairs=sum(counts.values()),both_ok=counts[2],both_failed=counts[0],different=counts[1])
print(result)
Path('availability.json').write_text(json.dumps(result,indent=2))
