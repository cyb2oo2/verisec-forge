"""Deterministic balanced panel. No model outputs or learned features."""
from collections import Counter, defaultdict
from base import *
from itertools import product
from domain import DOMAIN


def prior_inputs():
    return {DOMAIN[v["index"]] for v in read("../trace/catalog.json")["cases"].values()}

FAMILIES=("profit","sum","loot","product")


def choices(k,groups):
    for d in groups:
        for x,y in product(d["active"],d["inert"]):
            if x[0]!=y[0][::-1]:
                continue
            r={a:d[a] for a in ("var","states","prefixes","rest")}
            r.update(tails=[x[0],y[0]],truth=[x[1:],y[1:]])
            r["id"]=sha(["resume-block",k,r])[:14]
            yield r


def distinct(a,b):
    return ((a["states"],a["rest"])!=(b["states"],b["rest"]) and not any(x in b["prefixes"] for x in a["prefixes"])
            and not any(x in b["tails"] for x in a["tails"]))


def vectors(b):
    return {tuple(p+t) for p in b["prefixes"] for t in b["tails"]}


def assign(tips,rows,groups):
    stream=frame()
    pool=defaultdict(list)
    options={}
    for k,items in groups.items():
        m=rows[k]
        opt=list(choices(k,items))
        if m["family"] in FAMILIES and any(distinct(a,b) for a in opt for b in opt):
            pool[stream[m["repo"]],m["family"]].append(k)
            options[k]=opt
    shapes=set()
    owners=set()
    seen=prior_inputs()
    hist={g:Counter() for g in "AB"}
    picked=[]
    for turn in range(4):
        for g,fam in sorted(pool,key=lambda p:(len(pool[p]),sha(["priority",p,turn]))):
            def viable(k):
                m=rows[k]
                return m["shape"] not in shapes and owner(m["repo"]) not in owners
            for k in sorted(filter(viable,pool[g,fam]),key=lambda k:sha(["owner",k])):
                # Exclude all reused exact inputs. Penalize concentrated return histograms.
                opt=[b for b in options[k] if not vectors(b)&seen]
                def key(b):
                    inc=Counter(t for pair in b["truth"] for t in pair)
                    cost=sum(2*hist[g][y]*n+n*n for y,n in inc.items())
                    return (cost,b["id"])
                a=next((x for x in sorted(opt,key=key) if any(distinct(x,y) for y in opt)),None)
                if a is None:
                    continue
                def take(b):
                    seen.update(vectors(b))
                    hist[g].update(t for pair in b["truth"] for t in pair)
                take(a)
                b=min((z for z in opt if distinct(a,z)),key=key)
                take(b)
                picked.append(dict(unit=k,group=g,blocks=[a,b]))
                owners.add(owner(rows[k]["repo"]))
                shapes.add(rows[k]["shape"])
                break
    return dict(tips=tips,roster=rows,selected=picked)


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    doc=assign(*[read(d/f) for f in ("tips.json","roster.json","blocks.json")])
    save(d/"panel.json",doc)
    for group in "AB":
        rows=[x for x in doc["selected"] if x["group"]==group]
        print(group,len(rows),Counter(doc["roster"][x["unit"]]["family"]for x in rows))
        print("return counts",Counter(y for x in rows for b in x["blocks"] for t in b["truth"]for y in t))
    print(len(set().union(*(vectors(b)for x in doc["selected"] for b in x["blocks"]))),"distinct vectors")
