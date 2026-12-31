"""Bounded screening on length-four arrays under independent finite specifications."""
import sys
from pathlib import Path
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import itertools
import math
from functools import lru_cache
from harvest import *
from screen import bounded
from worker import load_function
from changes import matches

SUBS=[s for n in range(1,5) for s in itertools.combinations(range(4),n)]
PAIRS=list(itertools.combinations(range(4),2))
SPANS=list(itertools.combinations(range(5),2))


def increasing(x):
    return all(a<b for a,b in zip(x,x[1:]))


def zig(x):
    d=[b-a for a,b in zip(x,x[1:])]
    return all(d) and all(a*b<0 for a,b in zip(d,d[1:]))


def reference(f,x):
    if f=="trade":
        return max([0]+[x[j]-x[i] for i,j in PAIRS])
    if f=="trades":
        return sum(max(0,b-a)for a,b in zip(x,x[1:]))
    if f=="area":
        return max((j-i)*min(x[i],x[j])for i,j in PAIRS)
    if f=="water":
        return sum(min(max(x[:i+1]),max(x[i:]))-v for i,v in enumerate(x))
    if f=="loot":
        return max(sum(x[j] for j in s)for s in SUBS if all(b-a>1 for a,b in zip(s,s[1:])))
    if f=="steps":
        return min(sum(x[j] for j in s) for s in SUBS if s[0]<=1 and s[-1]>=2 and all(b-a<=2 for a,b in zip(s,s[1:])))
    if f=="inc" or f=="wiggle":
        return max(len(s)for s in SUBS if (increasing if f=="inc" else zig)([x[i]for i in s]))
    if f=="product" or f=="sum":
        return max((math.prod if f=="product" else sum)(x[i:j])for i,j in SPANS)
    pred={"run":increasing,"pairs":lambda s:len(set(s))<=2,"turbulence":zig}[f]
    return max(j-i for i,j in SPANS if pred(x[i:j]))


@lru_cache(None)
def domain(f):
    grid=(-2,-1,0,1,2,3) if f in ("product","sum") else range(4) if f=="pairs" else range(6)
    return tuple(itertools.product(grid,repeat=4))


@lru_cache(None)
def labels(f):
    return {x:reference(f,x) for x in domain(f)}


def run(fn,x):
    arr=list(x)
    result=bounded(lambda:fn(arr))
    if type(result)!=int or abs(result)>10**6 or len(arr)!=4:
        raise ValueError("return")
    return result,arr


ERRORS=(ValueError,IndexError,TypeError,NameError,OverflowError,ZeroDivisionError,KeyError,ArithmeticError)


def rule(u):
    names=LABEL[u["meta"]["fn"].lower().replace("_","")]
    p,f=(load_function(u[t])[0]for t in ("plain","code"))
    for x in domain(names[0]):
        y,z=run(p,x),run(f,x)
        if y!=z:
            return
        names=[name for name in names if y[0]==labels(name)[x]]
        if not names:
            return
    return names[0]


def trials(src,f):
    fn=load_function(src)[0]
    return {x:run(fn,x)[0] for x in domain(f)}


def discover(u,prior):
    if u["meta"]["view"]in prior:
        return {"status":"previous"}
    changes=list(variants(u["code"]))
    if not changes:
        return {"status":"no swap"}
    try:
        f=rule(u)
    except ERRORS:
        return {"status":"error"}
    if not f:
        return {"status":"other behavior"}
    attempts=[]
    for edit,alt in changes:
        z=dict(edit=edit,code=sha(alt))
        attempts.append(z)
        try:
            after=trials(alt,f)
        except ERRORS:
            z.update(status="error")
            continue
        support=list(matches(labels(f),after))
        z.update(status="eligible" if support else "no match",out=sha(list(after.values())),count=len(support))
    return dict(status="checked",family=f,attempts=attempts)


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    pool=read(d/"pool.json")
    prior=old()
    frame_map=frame()
    roster={}
    totals=Counter()
    shapes=defaultdict(set)
    for j,(k,u)in enumerate(pool.items()):
        r=discover(u,prior)
        roster[k]=dict(**u["meta"],**r)
        for a in r.get("attempts",[]):
            if a["status"]=="eligible":
                g=frame_map[u["meta"]["repo"]]
                key=(r["family"],g,tuple(a["edit"]["symbols"]))
                totals[key]+=1
                shapes[key].add(u["meta"]["shape"])
        if j%150==0:
            print(j,len(roster),flush=True)
    save(d/"roster.json",roster)
    print(Counter(r["status"]for r in roster.values()))
    print({str(k):len(v) for k,v in sorted(shapes.items())})
