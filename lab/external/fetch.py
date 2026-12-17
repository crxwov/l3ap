from pathlib import Path
import subprocess,concurrent.futures
URL='https://zenodo.org/records/7301756/files/encrypted_vpn_dataset.zip'
def get(dest,a,b):
    if dest.exists() and dest.stat().st_size==b-a+1:
        return
    subprocess.run(['curl.exe','-fsSL','--max-time','55','--max-filesize',str(b-a+1),'--range',f'{a}-{b}','-o',str(dest),URL],check=True)
    assert dest.stat().st_size==b-a+1
def download(i):
    f=files[i]
    end=min(files[i+1].header_offset if i+1<len(files) else 811738498,f.header_offset+1600000)
    dest=Path(f'slice{i}.bin')
    if Path('sample.zip').exists() and Path('sample.zip').stat().st_size>=end:
        with open('sample.zip','rb') as s:
            s.seek(f.header_offset)
            dest.write_bytes(s.read(end-f.header_offset))
    try:
        get(dest,f.header_offset,end-1)
        assert dest.read_bytes()[:4]==b'PK\x03\x04'
        print(i,'ok',flush=True)
    except Exception as e:
        print(i,type(e).__name__,flush=True)
if __name__=='__main__':
    if Path('sample.zip').exists() and Path('sample.zip').stat().st_size==811738498:
        with open('sample.zip','rb') as src:
            src.seek(811705730)
            Path('end.bin').write_bytes(src.read())
    get(Path('end.bin'),811705730,811738497)
    from indexer import listing
    files=listing()
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(download,[40,41,43]+[i for i in range(3,38) if i%6 in (4,5,1)]))
