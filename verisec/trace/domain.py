"""Study-defined independent specifications on nonnegative integer vectors."""
from common import *
from itertools import product,combinations

DOMAIN = list(product(range(4), repeat=5))
SUBSEQ = [z for i in range(1,6) for z in combinations(range(5),i)]
SPANS = [(i,j) for i,j in combinations(range(6),2)]


def increasing(a):
    return all(x<y for x,y in zip(a,a[1:]))


def zig(a):
    d = [y-x for x,y in zip(a,a[1:])]
    return all(d) and all(x*y<0 for x,y in zip(d,d[1:]))


def product_of(a):
    out = 1
    for x in a:
        out *= x
    return out


def cost(x, i=0):
    if i>=len(x):
        return 0
    return x[i]+min(cost(x,i+1),cost(x,i+2))


def reference(x):
    pairs=list(combinations(range(len(x)),2))
    spans=[x[i:j] for i,j in SPANS]
    subseqs=[tuple(x[i] for i in z) for z in SUBSEQ]
    return dict(
        trade=max([0]+[x[j]-x[i] for i,j in pairs]),
        trades=sum(max(0,b-a) for a,b in zip(x,x[1:])),
        loot=max(sum(x[i] for i in s) for s in SUBSEQ if all(v-u>1 for u,v in zip(s,s[1:]))),
        steps=min(cost(x),cost(x,1)),
        area=max((j-i)*min(x[j],x[i]) for i,j in pairs),
        water=sum(min(max(x[:i+1]),max(x[i:]))-v for i,v in enumerate(x)),
        inc=max(len(z) for z in subseqs if increasing(z)),
        run=max(len(z) for z in spans if increasing(z)),
        wiggle=max(len(z) for z in subseqs if zig(z)),
        turbulence=max(len(z) for z in spans if zig(z)),
        pairs=max(len(z) for z in spans if len(set(z))<=2),
        product=max(product_of(a) for a in spans))


def vectors():
    data=[reference(x) for x in DOMAIN]
    return {k:[r[k] for r in data] for k in data[0]}
