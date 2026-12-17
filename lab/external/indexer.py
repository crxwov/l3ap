import io,zipfile
from pathlib import Path
class Tail(io.BytesIO):
    def tell(self):
        return super().tell()+811705730
    def seek(self,offset,whence=0):
        return super().seek(offset-(811705730 if whence==0 else 0),whence)+811705730
def listing():
    return zipfile.ZipFile(Tail(Path('end.bin').read_bytes())).infolist()
if __name__=='__main__':
    for i,f in enumerate(listing()):
        if f.file_size: print(i,f.filename[22:],f.compress_size//1024)
