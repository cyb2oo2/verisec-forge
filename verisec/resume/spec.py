"""Independent finite specifications. Five elements, last two are the continuation."""
from itertools import combinations,product
from base import *
from domain import reference


def grid(family):
    return {"sum":(-3,-1,0,2,4),"product":(-2,-1,0,2,3)}.get(family,tuple(range(5)))


def extra(x):
    spans=[x[i:j] for i,j in combinations(range(6),2)]
    return dict(sum=max(map(sum,spans)),
                sight=max(x[i]+x[j]+i-j for i,j in combinations(range(5),2)),
                ascend=max(sum(s) for s in spans if all(a<b for a,b in zip(s,s[1:]))))


def specs():
    common=[]
    for x in product(grid("profit"),repeat=5):
        y=reference(x)
        common.append(dict(**y,**extra(x)))
    out={k:[z[k] for z in common] for k in common[0]}
    out["profit"]=out["trade"]
    out["sum"]=[extra(x)["sum"] for x in product(grid("sum"),repeat=5)]
    out["product"]=[reference(x)["product"] for x in product(grid("product"),repeat=5)]
    return out


def number(family,xs):
    j=0
    for x in xs:
        j=j*5+grid(family).index(x)
    return j


def value(ref,family,xs):
    require(len(xs)==5,"input length")
    return ref[family][number(family,xs)]
