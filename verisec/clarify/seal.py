"""Reveal cited test results only after locking adaptive model histories."""
from pathlib import Path
import sys
from family import pending,PROJECTS
from utils import read,ROOT,sha,require,check,save
from collect import git,directory


def metadata(v):
    return {k:dict(doc=d["doc"],lines=d["lines"],source_hash=sha(d["src"]),
                   description_hash=sha(d["description"])) for k,d in v.items()}


def titles(cache):
    for k,p in PROJECTS.items():
        title=git("-C",directory(cache,p["repo"]),"log","-1","--format=%s",p["change"]).decode().rstrip("\r\n")
        require(sha(title)==p["title"],k)
        yield k,title


if __name__=="__main__":
    folder=Path(sys.argv[1])
    check("decisions")
    d=pending(folder)
    if "--publish" in sys.argv:
        for key in ("answers","replays","views"):
            f=key+".json"
            require(not (ROOT/f).exists(),"exists")
            save(f,metadata(d[key]) if key=="views" else d[key],compact=key=="replays")
    for k,title in titles(folder):
        print(k,title)
