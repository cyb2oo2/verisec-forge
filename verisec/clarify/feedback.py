"""Does the second question gain anything from the first answer?"""
from copy import copy
from itertools import combinations
from collections import Counter
from utils import sha,read,save,require,Path,ROOT
from family import CLOSED,OLD,Panel,choose,PROJECTS,TARGETS,similarity,structural,SEED
from score import records,observed,average,MODELS
from prompts import select,aggregate


def contrast(p):
    for t in TARGETS:
        s=p.space(t)
        for q in s.menu:
            rest=tuple(j for j in s.menu if j!=q)
            branches=[]
            for z,v in sorted(s.values[q].items()):
                if v is None:continue
                left=tuple(i for i in s.population if s.at(i,q)==z)
                if not left or s.verdict(left)!="defer":continue
                scores=s.optimal(left,rest,1)
                if max(scores.values())==min(scores.values()):continue
                best=[j for j in rest if scores[j]==max(scores.values())]
                branches.append(dict(z=z,best=best,rows=list(left),score=scores))
            for a,b in combinations(branches,2):
                if not set(a["best"])&set(b["best"]):
                    return dict(t=t,q=q,rest=list(rest),arms=[a,b])


def challenge(data):
    items={}
    tasks={}
    for k in PROJECTS:
        p=Panel(k,data)
        c=contrast(p)
        if not c:continue
        items[k]=c
        for i,arm in enumerate(c["arms"]):
            u=copy(p)
            q=c["q"]
            reply=p.space(c["t"]).values[q][arm["z"]]
            u.y=tuple(reply if j==q else y for j,y in enumerate(p.y))
            tasks[k+"/"+str(i)]=select(u.space(c["t"]),"matrix",[q])
    return items,tasks


def first_gain(s):
    def rank(q):
        x,y=s.p.inputs[s.t],s.p.inputs[q]
        return (round(s.information(s.population,q),10),round(s.entropy(s.population,q),10),
                structural(x,y),similarity(x,y),sha([SEED,s.p.k,q]))
    return sorted(s.menu,key=rank,reverse=True)[:2]


def fixed(s):
    def rank(pair):
        a,b=pair
        subsets=[z for g in s.split(s.population,a) for z in s.split(g,b)]
        wins=sum(len(rows) for rows in subsets if s.verdict(rows)!="defer")
        return wins,sha([SEED,s.p.k,pair])
    return list(max(combinations(s.menu,2),key=rank))


def measure():
    data=records()
    logs={m:read("raw/"+m+".json") for m in MODELS}
    cases=read("cases.json")
    traces={}
    for k,c in cases.items():
        if not c["eligible"]:continue
        p=Panel(k,data)
        for mode in (CLOSED,OLD):
            for t in TARGETS:
                arm="matrix" if mode==CLOSED else "old"
                name=f"{k}/{t}/{arm}"
                s=p.space(t,mode)
                paths={m:[s.menu[i] for i in aggregate(log["stages"]["first"]["records"][name]["scores"])[:2]]
                       for m,log in logs.items()}
                paths.update(gain=first_gain(s),plan=fixed(s))
                row=traces[name]={}
                for a,pre in paths.items():
                    seq=c["spaces"][mode][str(t)]["methods"][a]
                    if a!="plan":require(seq["asked"][0]==pre[0],"first")
                    old=observed(s,pre)
                    x,y=old["hit"],seq["steps"][2]["hit"]
                    row[a]=dict(fixed=pre,active=seq["asked"],different=set(pre)!=set(seq["asked"]),
                                fixed_hit=x,active_hit=y,gain=y and not x,loss=x and not y)
    summary={}
    for arm in ("matrix","old"):
        summary[arm]={}
        for t in TARGETS:
            subset=[v for k,v in traces.items() if k.endswith(f"/{t}/{arm}")]
            summary[arm][str(t)]={a:{key:sum(v[a][key] for v in subset) for key in
                               ("different","fixed_hit","active_hit","gain","loss")} for a in subset[0]}
    return dict(paths=traces,summary=summary)


if __name__=="__main__":
    from family import pending
    import sys
    items,tasks=challenge(pending(Path(sys.argv[1])))
    print("Panels with provably disjoint useful follow-ups",len(items),len(tasks))
