"""New, previously unacquired owners after the digits study."""
from pathlib import Path
import sys

HOME=Path(__file__).resolve().parent
DIGITS=HOME.parent/"digits"
sys.path.insert(1,str(DIGITS))
import study
from study import sha,owner,require,encode,Counter,defaultdict
from archive import get,directory,git,blobs
from concurrent.futures import ThreadPoolExecutor


def read(f):
    return study.read(HOME/f)


def save(f,obj):
    study.save(HOME/f,obj)


def check(stage):
    pins=read(stage+".lock.json")
    for f,h in pins.items():
        require(sha((HOME/f).read_bytes())==h,"drift "+f)
    return sha(pins)


def frame():
    pool=list(study.owners())
    old=study.read("panel.json")["tips"]
    require(len(pool)==315 and set(pool[:160])==set(old),"previous search")
    require(len(set(map(owner,pool)))==315,"distinct owners")
    return {r:"AB"[i%2]for i,r in enumerate(pool[160:])}


if __name__=="__main__":
    from re import fullmatch
    d=Path(sys.argv[1]).resolve()
    (d/"git").mkdir(exist_ok=True,parents=True)
    names=list(frame())
    require(all(fullmatch(r"[\w.-]+/[\w.-]+",r) for r in names),"names")
    tips={}
    with ThreadPoolExecutor(10) as pool:
        for r,rev in zip(names,pool.map(lambda r:get(d,r,depth=1),names)):
            tips[r]=rev
            if len(tips)%30==0:
                print(len(tips),sum(map(bool,tips.values())),flush=True)
    save(d/"tips.json",tips)
    print("total",len(tips),sum(map(bool,tips.values())))
