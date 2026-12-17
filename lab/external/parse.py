from pathlib import Path
import zlib,struct,re,hashlib
import numpy as np
from indexer import listing


def load():
    result = {}
    files = listing()
    for path in sorted(Path('.').glob('slice*.bin')):
        i = int(path.stem[5:])
        f = files[i]
        blob = path.read_bytes()
        n,k = struct.unpack_from('<HH',blob,26)
        assert blob[30:30+n].decode()==f.filename
        raw = zlib.decompressobj(-15).decompress(blob[30+n+k:30+n+k+f.compress_size], 100_000_000)
        if len(blob)>=30+n+k+f.compress_size:
            assert zlib.crc32(raw)==f.CRC
        key = f.filename.split('/')[-2],Path(f.filename).stem
        windows = []
        groups = 0
        for flow in raw.split(b'"x_packets"')[1:]:
            sizes = np.array(re.findall(rb'"bytes"\s*:\s*"?(-?\d+)"?\s*,',flow),dtype=np.int64)
            if len(sizes)>=32:
                groups += 1
                windows.append(sizes[:len(sizes)//32*32].reshape(-1,32))
        if not windows:
            raise ValueError(key)
        rows = np.vstack(windows)
        result[key] = (rows[np.linspace(0,len(rows)-1,min(len(rows),2000),dtype=int)],
                       groups,len(rows),hashlib.sha256(blob).hexdigest())
    return result


if __name__=='__main__':
    for key,(rows,count,total,_) in load().items():
        print(key,count,total,int(np.max(abs(rows))))
