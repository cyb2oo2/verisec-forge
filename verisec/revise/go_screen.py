"""Screen ordinary Go changes in a second frame, disjoint even at legacy aliases."""
from concurrent.futures import ThreadPoolExecutor
import sys
from utils import *
from archive import git,directory
from mine import HINT,BLOCK

def log(d,r,t):
    if not t:return []
    data=git("-C",directory(d,r),"log","-550","--no-merges","--format=%x1e%H %P %s","--name-status","--no-renames",t)
    for entry in data.decode("utf8","replace").split("\x1e")[1:]:
        lines=entry.splitlines()
        f=lines[0].split(" ",2)
        if len(f)!=3 or len(f[1])!=40 or BLOCK.search(f[2]) or not HINT.search(f[2]):continue
        paths=[s[2:] for s in lines[1:] if re.fullmatch(r"[MA]\t[\w/.-]{1,145}\.go",s) and not BLOCK.search(s[2:])]
        src=[s for s in paths if not s.endswith("_test.go")]
        tests=[s for s in paths if s.endswith("_test.go")]
        if 1<=len(src)<=3 and 1<=len(tests)<=3:
            yield dict(repo=r,b=f[1],c=f[0],title=f[2],src=src,tests=tests)

if __name__=="__main__":
    d=Path(sys.argv[1])
    tips=json.loads((d/"tips.json").read_bytes())
    require(not set(map(norm,tips))&(prior()|used()|set(map(norm,read("../clarify/frame.json")['tips']))),"prior")
    def get(item):return list(log(d,*item))
    with ThreadPoolExecutor(5) as pool:
        full={x["c"][:8]:x for rows in pool.map(get,tips.items()) for x in rows}
    (d/"changes.json").write_bytes(encode(full))
    print(len(tips),len(full))
