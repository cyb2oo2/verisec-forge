"""Before-outcome scoring of numerical answers and owner-clustered switch contrasts."""
import re
from collections import Counter,defaultdict
from itertools import product
from make import *


def parse(text):
    hit=re.fullmatch(r"([+-]?[0-9]{1,6})\.?",text.strip())
    return int(hit[1]) if hit else None


def readout(raw,method):
    require(method in ("open","digits"),"reader")
    return {k:parse(a[0]) if method=="open" else max(range(10),key=a[2].__getitem__)
            for k,a in raw["answers"].items()}


def assess(a,y):
    valid=None not in a
    switch=valid and a[0]!=a[1]
    return dict(n=1,valid=int(valid),switch=int(switch),same=int(valid and not switch),
                exact=int(a==y),reverse=int(a==y[::-1]),hits=sum(u==v for u,v in zip(a,y)),
                invalid=a.count(None))


def reference(vals):
    # Convolution is the full sign enumeration with multiplicity.
    dist=Counter({0:1})
    for v in vals:
        updated=Counter()
        for old,n in dist.items():
            updated[old-v]+=n
            updated[old+v]+=n
        dist=updated
    size=2**len(vals)
    require(sum(dist.values())==size,"signs")
    return sum(n for v,n in dist.items() if abs(v)>=abs(sum(vals)))/size


def pair_summary(records):
    total={key:Counter() for key in ("active","quiet")}
    both=selective=0
    for a,z in records:
        total["active"].update(a)
        total["quiet"].update(z)
        both+=a["exact"]*z["exact"]
        selective+=a["switch"]*z["same"]
    return dict(**total,all4=both,selective=selective,
                misses=len(records)-total["active"]["switch"],false_switches=total["quiet"]["switch"])


def pairs(b,i,arm,pred):
    for t in range(2):
        y=b["truth"][t]
        if arm in ("natural","resume"):
            a=[pred[uid(b,[t,arm,j,j])]for j in range(2)]
        elif arm in MODES:
            a=[pred[uid(b,[t,arm,i,j])]for j in range(2)]
            if arm!="live":
                y=[y[i]]*2
        elif arm=="copy":
            a=b["states"]
        elif arm=="ignore":
            a=[y[i]]*2
        elif arm=="shift":
            a=[y[i]+s-b["states"][i] for s in b["states"]]
        elif arm=="executor":
            a=y
        else:
            raise ValueError(arm)
        yield assess(a,y)


def block(b,pred):
    d={arm:[list(pairs(b,i,arm,pred)) for i in range(1 if arm in ("natural","resume") else 2)]
       for arm in LANES+("copy","ignore","shift","executor")}
    extra=Counter()
    for t,i in product(range(2),repeat=2):
        y=b["truth"][t]
        orig=pred[uid(b,[t,"natural",i,i])]
        own=pred[uid(b,[t,"live",i,i])]
        alt=pred[uid(b,[t,"live",i,1-i])]
        fix=orig==y[i]
        extra.update(n=1,natural=int(fix),truthful=int(own==y[i]),alternative=int(alt==y[1-i]),
                     gained=int(not fix and own==y[i]),lost=int(fix and own!=y[i]),
                     retained_on_change=int(t==0 and alt==y[i]),
                     changed_correct=int(t==0 and alt==y[1-i]),
                     repeats=int(own in b["states"])+int(alt in b["states"]),
                     copies=int(own==b["states"][i])+int(alt==b["states"][1-i]))
    return dict(arms=d,extra=extra)


def pool(blocks):
    extra=Counter()
    arms=defaultdict(list)
    for z in blocks:
        extra.update(z["extra"])
        for arm,rows in z["arms"].items():
            arms[arm].extend(rows)
    allarms={k:pair_summary(v) for k,v in arms.items()}
    def slope(k):
        r=allarms[k]
        return r["active"]["switch"]-r["quiet"]["switch"]
    return dict(arms=allarms,extra=extra,contrast=slope("live")-slope("dead"),
                guard_contrast=slope("live")-slope("guard"))


def summarize(panel,pred,which):
    ledger={}
    byfamily=defaultdict(list)
    for x in panel["selected"]:
        if x["group"] not in which:
            continue
        u=x["unit"]
        ledger[u]=[block(b,pred)for b in x["blocks"]]
        byfamily[panel["roster"][u]["family"]].extend(ledger[u])
    z=pool([b for rows in ledger.values()for b in rows])
    z["clusters"]={k:pool(v)["contrast"] for k,v in ledger.items()}
    z["families"]={f:pool(rows) for f,rows in byfamily.items()}
    z["tail"]=reference(list(z["clusters"].values()))
    complete=all(r["valid"]*100>=95*r["n"] for a in ("live","dead")
                 for r in (z["arms"][a]["active"],z["arms"][a]["quiet"]))
    v=z["arms"]["live"]
    z["coverage"]=complete
    z["criterion"]=bool(complete and z["contrast"]>0 and z["tail"]<.05 and
                        v["active"]["exact"]>v["active"]["reverse"] and v["all4"])
    return z


def grade(pred,panel,questions):
    require(set(pred)==set(questions),"all question ids required")
    counts={}
    valid=0
    for name in ("copy","math","write"):
        group=[k for k,v in questions.items() if v["task"]==name]
        require(len(group)==20,"calibration")
        counts[name]=sum(pred[k]==questions[k]["answer"] for k in group)
        valid+=sum(pred[k] is not None for k in group)
    counts["valid"]=valid
    eligible=valid>=54 and counts["copy"]>=19 and counts["math"]>=16 and counts["write"]>=16
    sets={g:summarize(panel,pred,g) for g in ("A","B","AB")}
    gate=eligible and all(sets[g]["coverage"] for g in "AB")
    return dict(checks=counts,gate=gate,groups=sets,replicated=gate and all(sets[g]["criterion"]for g in "AB"))


def score(log):
    p,q=read("panel.json"),read("questions.json")
    return {m:grade(readout(log,m),p,q) for m in ("open","digits")}


def compute():
    check("protocol")
    check("forecasts")
    return {m:score(read("raw/"+m+".json")) for m in MODELS}


if __name__=="__main__":
    result=compute()
    if "--check" in sys.argv:
        require(result==read("results.json"),"scores changed")
    else:
        save("results.json",result)
    for m,z in result.items():
        for method,v in z.items():
            print(m,method,v["checks"],v["gate"],v["replicated"])
            for g in "AB":
                a=v["groups"][g]
                print(g,a["contrast"],a["tail"],a["arms"]["live"])
