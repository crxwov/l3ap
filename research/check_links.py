from pathlib import Path
import re, concurrent.futures, json
from urllib.request import urlopen
links = set(re.findall(r'\]\((https://[^)\s]+)\)', '\n'.join(f.read_text('utf8') for f in Path('.').glob('*.md'))))
cache = Path("checked.json")
out = json.loads(cache.read_text()) if cache.exists() else {}
def check(link):
    try:
        with urlopen(link,timeout=7) as r:
            return r.status
    except Exception as e:
        return type(e).__name__
with concurrent.futures.ThreadPoolExecutor(6) as pool:
    remaining = sorted(links - set(out))
    for link,status in zip(remaining,pool.map(check,remaining)):
        out[link]=status
cache.write_text(json.dumps(out))
print(len(links))
for link in sorted(links):
    if out.get(link)!=200:print(out.get(link),link[:140])
