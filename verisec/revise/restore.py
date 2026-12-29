"""Fetch only the ten frozen histories into a new directory. No working tree checkout."""
from concurrent.futures import ThreadPoolExecutor
import sys
from utils import *
from archive import git,directory
from panel import LIST

def restore(d):
    changes={k:{f:p[f] for f in ("repo","b","c","title","src","tests")} for k,p in read("cases.json").items()}
    changes["940609b2"]=read("exception.json")
    require(set(changes)==set(LIST),"selection")
    def get(item):
        key,p=item
        loc=directory(d,p["repo"])
        require(re.fullmatch(r"[\w.-]+/[\w.-]+",p["repo"]),"repo")
        if not loc.exists():git("init","--bare",loc)
        def head():
            return git("-C",loc,"log","-1","--format=%H %P %s",p["c"]).decode().strip()
        try:head()
        except Exception:git("-C",loc,"fetch","--no-tags","--depth=2","https://github.com/"+p["repo"]+".git",p["c"])
        require(head()==p["c"]+" "+p["b"]+" "+p["title"],"history mismatch")
        print(key,p["repo"],flush=True)
    (d/"git").mkdir(exist_ok=True,parents=True)
    require(not (d/"changes.json").exists(),"choose a new destination")
    with ThreadPoolExecutor(4) as pool:list(pool.map(get,changes.items()))
    (d/"changes.json").write_bytes(encode(changes))

if __name__=="__main__":restore(Path(sys.argv[1]))
