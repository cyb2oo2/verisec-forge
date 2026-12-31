"""Independent length-six specifications, finite inputs and eligibility for numeral crossing."""
from itertools import combinations,product
from functools import lru_cache
from math import prod
from study import *

SPANS=tuple(combinations(range(7),2))
PAIRS=tuple(combinations(range(6),2))
PICKS=tuple(s for n in range(4)for s in combinations(range(6),n) if all(b-a>1 for a,b in zip(s,s[1:])))


def reference(name,x):
    if name=="profit":
        return max([0]+[x[j]-x[i] for i,j in PAIRS])
    if name=="gain":
        return sum(max(0,b-a) for a,b in zip(x,x[1:]))
    if name=="area":
        return max((j-i)*min(x[i],x[j])for i,j in PAIRS)
    if name=="water":
        return sum(min(max(x[:i+1]),max(x[i:]))-a for i,a in enumerate(x))
    if name=="loot":
        return max(sum(x[i]for i in s) for s in PICKS)
    if name=="sum":
        return max(sum(x[i:j]) for i,j in SPANS)
    if name=="product":
        return max(prod(x[i:j]) for i,j in SPANS)
    raise ValueError(name)


@lru_cache(None)
def domain(name):
    grid=(-2,0,1,3) if name=="sum" else (0,2,3,7) if name in ("profit","gain") else (0,1,2,3)
    return tuple(product(grid,repeat=6))


@lru_cache(None)
def labels(name):
    return tuple(reference(name,x)for x in domain(name))


def variants(b):
    for side in range(2):
        yield side,"base",0
        for mask,order in product(("00","01","10","11"),range(2)):
            yield side,mask,order


def codeid(b,side,mask,order):
    return sha(["cue",b["id"],side,mask,order])[:16]


def slots(b,mask,order):
    pair=[b["answers"][i] if c=="1" else b["fillers"][i] for i,c in enumerate(mask)]
    return pair[::-1] if order else pair
