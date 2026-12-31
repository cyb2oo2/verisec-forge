"""Read only Git data. The two owner lists are fixed before collection."""
from concurrent.futures import ThreadPoolExecutor
from base import *
from archive import get

if __name__=="__main__":
    dst=Path(sys.argv[1]).resolve()
    (dst/"git").mkdir(exist_ok=True,parents=True)
    names=frame()
    with ThreadPoolExecutor(8) as pool:
        pairs=pool.map(lambda r:get(dst,r,depth=1),names)
        tips={}
        for r,rev in zip(names,pairs):
            tips[r]=rev
            if len(tips)%25==0:
                print(len(tips),sum(bool(v)for v in tips.values()),flush=True)
    save(dst/"tips.json",tips)
    print(len(tips),sum(bool(v)for v in tips.values()))
