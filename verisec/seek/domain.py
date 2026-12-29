from itertools import product
from utils import *
DOMAIN=[list(a) for n in range(2,6) for a in product(range(3),repeat=n)]
def oracle(x):
    return [j for j in range(3) for _ in range(x.count(j))]
def valid(x,y):
    return (type(y)==list and len(y)==len(x) and all(type(z)==int for z in y)
            and all(a<=b for a,b in zip(y,y[1:])) and all(x.count(i)==y.count(i) for i in range(3)))
def owner(r):return r.split("/")[0].lower()
def rank(r):return sha(["seek-1",owner(r)])
def ident(p):return sha([p["repo"],p["file"],p["fn"],p["b"]])[:12]
def kind(x):
    if x is None:return "exception"
    return "ordinary"
