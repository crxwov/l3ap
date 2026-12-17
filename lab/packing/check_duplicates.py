"""Audit only: compare TCP sequence intervals inside the isolated lab, output counts, not sequences."""
import base64
import sys
import zlib
from pathlib import Path
from run_lab import remote

base=Path("capture.py").read_text().split("if __name__==")[0]
base=base.replace("rows.append([(t-start)//1000", "rows.append([struct.unpack_from('!I',pkt,off+4)[0],(t-start)//1000")
model=Path("model.py").read_text()
replay="\n".join(line for line in Path("replay.py").read_text().splitlines()
                 if not line.startswith(("from capture import","from model import")))
replay=replay[:replay.index("    packets=[")]+"""
    got=sum(v[3] for v in rows)
    unique=0
    for positive in (True,False):
        segments=sorted((seq,size) for seq,t,n,size,_ in rows if size and (n>0)==positive)
        last=-1
        for seq,size in segments:
            unique+=max(0,seq+size-max(last,seq))
            last=max(last,seq+size)
    return (got-expected,unique-expected)
"""+replay[replay.index("def session"):]
replay=replay.replace("print(json.dumps(output,separators=(',',':')),flush=True)","print(json.dumps(list(output['arms'].values())),flush=True)")
payload=zlib.compress(b'\n'.join(Path('sessions.jsonl').read_bytes().splitlines()[:160]))
source=base+'\n'+model+'\n'+replay+f'\nimport base64,zlib\nrows=zlib.decompress(base64.b64decode({base64.b64encode(payload)!r}))\nrun_replay(map(json.loads,rows.splitlines()))\n'
remote(sys.argv[1],source,Path('audit.jsonl'))
