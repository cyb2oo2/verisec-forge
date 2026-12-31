"""Bare depth-one Git retrieval. Never import upstream project modules."""
import re
from concurrent.futures import ThreadPoolExecutor
from study import *
from archive import get


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    (d/"git").mkdir(exist_ok=True,parents=True)
    names=list(frame())
    require(all(re.fullmatch(r"[\w.-]+/[\w.-]+",r) for r in names),"names")
    tips={}
    with ThreadPoolExecutor(9) as pool:
        for r,head in zip(names,pool.map(lambda r:get(d,r,depth=1),names)):
            tips[r]=head
            if len(tips)%25==0:
                print(len(tips),sum(map(bool,tips.values())),flush=True)
    save(d/"tips.json",tips)
    print("total",len(tips),sum(map(bool,tips.values())))
