"""Reconcile the label-free fast path with the archived Q7 generations."""
from endpoints import *
from statistics import median


def costs():
    p=read("panel.json")
    t=read("truth.json")
    cpu=read("cpu.json")
    log=read("raw/Q7.json")
    raw=log["answers"]
    fast=read("prefill.json")
    require(fast["model"]==log["pin"]and fast["k"]==4 and set(fast["groups"])==set(cpu),"prefill")
    total=Counter()
    timed={k:math.fsum(median(v[k])*16 for v in cpu.values())/1e6 for k in ("old","new","probe")}
    case_scores=[]
    for s in p["selected"]:
        k=s["unit"]
        scores={}
        y={}
        for i in range(16):
            a,b=[key(s["tag"],i,"full",j)for j in (0,1)]
            scores[a]=shift(raw[a][2:],raw[b][2:])
            y[a]=int(t[a]["before"]!=t[a]["after"])
        rows=fast["groups"][k]
        require(len(rows)==16 and {u["id"]for u in rows}==set(y),"coverage")
        require(all(shift(u["old"],u["new"])==u["score"] for u in rows),"TV")
        require(rows==sorted(rows,key=lambda u:(-u["score"],u["id"])),"sort")
        chosen=[u["id"]for u in rows[:4]]
        require(chosen==fast["selected"][k],"budget")
        direct=sorted(scores,key=lambda x:(-scores[x],x))[:4]
        total.update(overlap=len(set(chosen)&set(direct)),groups_same_set=int(set(direct)==set(chosen)),
                     fast_exact=sum(y[a] for a in chosen),direct_exact=sum(y[a] for a in direct),
                     different=sum(u["score"]!=scores[u["id"]]for u in rows))
        case_scores.append(credit([u["score"] for u in rows],[y[u["id"]]for u in rows],4))
    warm=fast["prepare"]+fast["forward_and_rank"]
    return dict(total=dict(total),fast_expected=float(sum(case_scores)),cpu=timed,
                fast={k:v for k,v in fast.items()if k not in ("groups","selected")},
                warm=warm,break_even_ms=warm/360*1000)


if __name__=="__main__":
    out=costs()
    if "--check" in sys.argv:
        require(out==read("cost-results.json"),"cost drift")
    else:
        save("cost-results.json",out)
    print(out)
