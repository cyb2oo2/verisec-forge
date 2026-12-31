"""Deterministic two-by-two assignment using numeric evidence only."""
from collections import defaultdict, Counter
from itertools import combinations
from domain import *

FAMILIES={
    "test":("area","water","loot","inc","run","product"),
    "train":("trade","trades","steps","wiggle","turbulence","pairs"),
}
LIMIT={"test":12,"train":18}


def crossings(v,a,b):
    lookup=defaultdict(list)
    out=[]
    for i,x in enumerate(DOMAIN):
        y,z=v[a][i],v[b][i]
        if y==z or max(y,z)>9:
            continue
        group=tuple(sorted(x))
        out.extend((j,i) for j in lookup[group,z,y])
        lookup[group,y,z].append(i)
    return sorted(out,key=lambda p:sha(["cross",a,b,p]))


def select(pool,log):
    spec=vectors()
    by=defaultdict(list)
    for k,d in log.items():
        if d["status"]=="ready":
            by[d["family"]].append(k)
    for fam in by:
        by[fam].sort(key=lambda k:sha(["source",k]))
    freq=Counter(owner(pool[k]["meta"]["repo"]) for fam in by for k in by[fam])
    for fam in by:
        by[fam].sort(key=lambda k:freq[owner(pool[k]["meta"]["repo"])])
    used,owners,codes=set(),set(),set()
    def viable(k):
        p=pool[k]["meta"]
        return owner(p["repo"]) not in owners and p["view"] not in codes
    pairs=[]
    for split,families in FAMILIES.items():
        choices={(a,b):crossings(spec,a,b) for a,b in combinations(families,2)}
        times=Counter()
        for pos in range(LIMIT[split]):
            found=False
            for a,b in sorted(choices,key=lambda c:(times[c],sha(["family",c]))):
                if not choices[a,b]:
                    continue
                for l in filter(viable,by[a]):
                    for r in filter(viable,by[b]):
                        if owner(pool[l]["meta"]["repo"])==owner(pool[r]["meta"]["repo"]):
                            continue
                        done=set()
                        samples=[]
                        for i,j in choices[a,b]:
                            if {i,j} & (used | done):
                                continue
                            if not all(str(t) in log[u]["events"] for t in (i,j) for u in (l,r)):
                                continue
                            samples.append([i,j])
                            done.update((i,j))
                            if len(samples)==2:
                                break
                        if len(samples)!=2:
                            continue
                        uid=sha([split,l,r])[:12]
                        blocks=[]
                        for ordinal,inputs in enumerate(samples):
                            # The two outputs trade places. Select the higher once, the lower once.
                            ys=sorted(spec[a][t] for t in inputs)
                            bit=(int(uid,16)+ordinal)%2
                            blocks.append(dict(id=uid+str(ordinal),calls=inputs,claim=ys[bit]))
                        pairs.append(dict(split=split,id=uid,units=[l,r],blocks=blocks))
                        used.update(done)
                        for u in (l,r):
                            p=pool[u]["meta"]
                            owners.add(owner(p["repo"]))
                            codes.add(p["view"])
                        times[a,b]+=1
                        found=True
                        break
                    if found:
                        break
                if found:
                    break
            if not found:
                break
    return pairs


def generate(d,extra=False):
    pool=read(d/"pool.json")
    log=read(d/"behavior.json")
    pairs=select(pool,log)
    tips=read(d/"tips.json")
    if extra:
        tips.update(read(d/"extra.json"))
    v=vectors()
    roster={k:dict(**u["meta"],**{z:a for z,a in log[k].items() if z!="events"}) for k,u in pool.items()}
    keys=sorted(k for p in pairs for k in p["units"])
    views={k:pool[k]["code"] for k in keys}
    traces={k:dict(watch=log[k]["watch"],calls={}) for k in keys}
    for pair in pairs:
        for u in pair["units"]:
            for block in pair["blocks"]:
                for j in block["calls"]:
                    t=log[u]["events"][str(j)]
                    traces[u]["calls"][str(j)]=dict(states=t,result=v[log[u]["family"]][j])
    print(Counter(p["split"] for p in pairs))
    for split in FAMILIES:
        print(split,Counter(tuple(log[u]["family"] for u in p["units"]) for p in pairs if p["split"]==split))
    return dict(tips=tips,roster=roster,pairs=pairs,domain=sha(DOMAIN),views=sha(views)),views,traces


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    m,v,t=generate(d,"--extra" in sys.argv)
    if "--save" in sys.argv:
        save("frame.json",m,True)
        save("traces.json",t)
        save(d/"views.json",v,True)
