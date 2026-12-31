"""Choose disjoint bodies and inputs. No tokenizer or model responses enter selection."""
from rules import *

TARGET=4
BLOCKS=4


@lru_cache(None)
def baskets(family,digits):
    groups=defaultdict(lambda:defaultdict(list))
    for x,y in zip(domain(family),labels(family)):
        absent=set(range(10))-set(digits)-set(map(abs,x))
        if y in absent and len(absent)>=4:
            groups[tuple(sorted(x)),tuple(a<0 for a in x)][y].append(x)
    return [(a,b,g[a],g[b])for g in groups.values() for a,b in combinations(sorted(g),2)]


def candidates(roster,groups):
    pool=defaultdict(list)
    for k,m in roster.items():
        if m["status"]!="eligible":
            continue
        name=m["family"]
        opts=baskets(name,tuple(m["digits"]))
        if len({y for a,b,_,_ in opts for y in (a,b)})>=4 and len(opts)>=BLOCKS:
            pool[name,groups[m["repo"]]].append(k)
    return pool


def draft(k,m,seen,counts):
    options=baskets(m["family"],tuple(m["digits"]))
    used=set(seen)
    prior=counts.copy()
    pairs=Counter()
    local=Counter()
    blocks=[]
    for j in range(BLOCKS):
        scores=[]
        for h,(a,b,left,right) in enumerate(options):
            l=[x for x in left if x not in used]
            r=[x for x in right if x not in used]
            if not l or not r:
                continue
            key=(pairs[a,b],local[a]+local[b],prior[a]+prior[b],sha(["basket",k,j,h]))
            scores.append((key,a,b,l,r))
        if not scores:
            return []
        _,a,b,l,r=min(scores)
        x=min(l,key=lambda row:sha(["input",k,j,row]))
        y=min(r,key=lambda row:sha(["input",k,j,row]))
        if int(sha(["side",k,j])[:3],16)%2:
            a,b=b,a
            x,y=y,x
        valid=set(range(10))-set(m["digits"])-set(map(abs,x))-{a,b}
        fillers=sorted(valid,key=lambda c:sha(["filler",k,j,c]))[:2]
        block=dict(inputs=[list(x),list(y)],answers=[a,b],fillers=fillers)
        block.update(id=sha(["block",k,block])[:14])
        blocks.append(block)
        used.update((x,y))
        pairs[min(a,b),max(a,b)]+=1
        local.update([a,b])
        prior.update([a,b])
    return blocks


def select(roster,groups):
    pool=candidates(roster,groups)
    def supply(f,g):
        return len({roster[k]["shape"] for k in pool[f,g]})
    family_names={f for f,g in pool}
    order=sorted(family_names,key=lambda f:(-min(supply(f,g)for g in "AB"),-sum(supply(f,g)for g in "AB"),f))
    families=order[:TARGET]
    seen=set()
    shapes=set()
    owners=set()
    hist={g:Counter()for g in "AB"}
    chosen=[]
    for j in range(TARGET):
        requests=sorted(product(families,"AB"),key=lambda z:(supply(*z),sha(["round",j,z])))
        for f,g in requests:
            for k in sorted(pool[f,g],key=lambda key:sha(["selected",key])):
                m=roster[k]
                if m["shape"] in shapes or owner(m["repo"]) in owners:
                    continue
                blocks=draft(k,m,seen,hist[g])
                if not blocks:
                    continue
                chosen.append(dict(unit=k,cohort=g,blocks=blocks))
                shapes.add(m["shape"])
                owners.add(owner(m["repo"]))
                for b in blocks:
                    hist[g].update(b["answers"])
                    seen.update(map(tuple,b["inputs"]))
                break
    return dict(families=families,selected=chosen,coverage={f:[supply(f,g)for g in "AB"]for f in order})


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    tips,roster=read(d/"tips.json"),read(d/"roster.json")
    panel=dict(tips=tips,roster=roster,**select(roster,frame(len(tips))))
    print(panel["coverage"])
    for g in "AB":
        s=[r for r in panel["selected"] if r["cohort"]==g]
        print(g,len(s),Counter(roster[r["unit"]]["family"]for r in s),Counter(a for r in s for b in r["blocks"]for a in b["answers"]))
    if "--save" in sys.argv:
        save("panel.json",panel)
