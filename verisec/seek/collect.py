from archive import get,ThreadPoolExecutor,as_completed
from utils import *
import sys

if __name__=="__main__":
    folder=Path(sys.argv[1])
    (folder/"git").mkdir(exist_ok=True,parents=True)
    repos=(ROOT/("supplement.txt" if "--more" in sys.argv else "sources.txt")).read_text().split()
    require(not set(map(norm,repos))&forbidden(),"prior")
    name="extra.json" if "--more" in sys.argv else "tips.json"
    tips={}
    with ThreadPoolExecutor(7) as pool:
        tasks={pool.submit(get,folder,r,400):r for r in repos}
        for n,f in enumerate(as_completed(tasks),1):
            tips[tasks[f]]=f.result()
            (folder/name).write_bytes(encode(tips))
            if n%20==0:print(n,sum(bool(v) for v in tips.values()),flush=True)
    print(len(tips),sum(bool(v) for v in tips.values()))
