"""Reproduce the benchmark or round-trip a local file in memory."""
import argparse
import json
import random
from hashlib import sha256
from pathlib import Path
from stripe import encode, decode, inspect_size, WIDTH, DEPTH, SIZE, HEADER


def check(data, burst, start):
    frames = encode(data)
    if start < 0 or burst < 0 or start+burst > len(frames):
        raise ValueError('loss range outside frame sequence')
    remaining = frames[:start]+frames[start+burst:]
    random.Random(72).shuffle(remaining)
    recovered = decode(remaining)
    if recovered != data:
        raise ValueError('round trip mismatch')
    return recovered


def benchmark():
    rng = random.Random(64)
    unit = WIDTH*DEPTH*SIZE
    result = []
    for size in (unit, unit+1, 2*unit):
        data = rng.randbytes(size)
        normal, striped = encode(data, False), encode(data)
        assert sorted(normal) == sorted(striped)
        assert inspect_size(striped) == size
        row = dict(size=size, sent=sum(map(len,striped)), frames=len(striped), bursts={})
        for loss in (1,2,4,8,9):
            total = len(normal)-loss+1
            counts = dict(positions=total)
            for name, frames in [('normal',normal),('striped',striped)]:
                ok = 0
                ids = [HEADER.unpack_from(f)[2] for f in frames]
                for i in range(total):
                    expected = len(set(ids[i:i+loss])) == loss
                    rest = frames[:i]+frames[i+loss:]
                    rng.shuffle(rest)
                    try:
                        decoded = decode(rest)
                    except ValueError:
                        assert not expected
                    else:
                        assert expected and decoded == data
                        ok += 1
                counts[name] = ok
            row['bursts'][loss] = counts
        result.append(row)
    for count in range(1,201):
        for size in (SIZE*count-1,SIZE*count,SIZE*count+1):
            assert inspect_size(encode(bytes(size))) == size
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('source',type=Path,nargs='?')
    parser.add_argument('--out',type=Path)
    parser.add_argument('--drop',type=int,default=1)
    parser.add_argument('--start',type=int,default=0)
    args = parser.parse_args()
    if args.source is None:
        if args.out:
            parser.error('source required')
        print(json.dumps(benchmark(),indent=2))
    else:
        try:
            restored = check(args.source.read_bytes(), args.drop, args.start)
            if args.out:
                with args.out.open('xb') as f:
                    f.write(restored)
            print('verified',len(restored),'bytes',sha256(restored).hexdigest())
        except (ValueError,OSError) as exc:
            parser.error(str(exc))
