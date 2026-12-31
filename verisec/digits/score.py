"""Matched free-integer outcomes and paired digit log-odds diagnostics, standard library."""
import math
import re
from rules import *

ARMS=("off","full","generated")
MASKS=("00","01","10","11")


def parse(s):
    m=re.fullmatch(r"([+-]?[0-9]{1,6})\.?",s.strip())
    return int(m[1]) if m else None


def tail(xs):
    dist=Counter({0:1})
    for x in xs:
        z=Counter()
        for v,n in dist.items():
            z[v-x]+=n
            z[v+x]+=n
        dist=z
    return sum(n for v,n in dist.items() if abs(v)>=abs(sum(xs)))/2**len(xs)


def readings(data,arm,method):
    require(method in ("free","digit"),"method")
    return {k:parse(r[arm][0]) if method=="free" else max(range(10),key=r[arm][2].__getitem__)for k,r in data.items()}


def quality(pred,q):
    d=Counter()
    for k,r in q.items():
        if r["task"] in ("base","cross"):
            continue
        d["valid"]+=int(pred[k] is not None)
        d[r["task"]]+=int(pred[k]==r["answer"])
    d["pass"]=bool(d["valid"]>=54 and d["copy"]>=19 and d["math"]>=16 and d["write"]>=16)
    return dict(d)


def ordered(a,b,c,d):
    good=a==c
    new=b==d
    return dict(n=1,valid=int(a is not None and b is not None),flip=int(a is not None and b is not None and a!=b),
                changed=int(a!=b),gained=int(new and not good),lost=int(good and not new),
                both=int(good and new),reverse=int(a==d and b==c))


def tally(pred,rows):
    cells={a:Counter() for a in (*MASKS,"base")}
    semantic=Counter()
    plain=Counter()
    switches=Counter()
    flips=Counter()
    swap=Counter()
    scores=Counter()
    for row in rows:
        for b in row["blocks"]:
            answers=b["answers"]
            def answer(i,mask,o):
                return pred[codeid(b,i,mask,o)]
            for i,mask,o in variants(b):
                y=answers[i]
                p=answer(i,mask,o)
                hit=int(p==y)
                tag="base" if mask=="base" else mask[::1 if i==0 else -1]
                cells[tag].update(n=1,correct=hit,invalid=int(p is None),foil=int(p==answers[1-i]))
                if i==0:
                    stat=ordered(p,answer(1,mask,o),*answers)
                    (plain if mask=="base" else semantic).update(stat)
                if mask=="base":
                    continue
                scores.update(n=1,correct=hit,invalid=int(p is None),
                              target=hit*(1 if tag[0]=="1" else -1),foil=hit*(1 if tag[1]=="1" else -1))
                if o==0:
                    swap.update(ordered(p,answer(i,mask,1),y,y))
                for j in range(2):
                    if mask[j]=="0":
                        alt=mask[:j]+"1"+mask[j+1:]
                        (switches if i==j else flips).update(ordered(p,answer(i,alt,o),y,y))
    require(switches["gained"]-switches["lost"]==scores["target"],"target difference")
    require(flips["gained"]-flips["lost"]==scores["foil"],"foil difference")
    return dict(cells=cells,total=scores,semantic=semantic,plain=plain,target=switches,foil=flips,positions=swap)


def compare(a,b,rows):
    acc=Counter()
    for r in rows:
        for block in r["blocks"]:
            for i,mask,o in variants(block):
                if mask=="base":
                    continue
                k=codeid(block,i,mask,o)
                y=block["answers"][i]
                acc.update(ordered(a[k],b[k],y,y))
    return acc


def analysis(predictions,q,panel):
    valid={a:quality(v,q)for a,v in predictions.items()}
    groups={}
    for name in ("A","B","AB"):
        rows=[s for s in panel["selected"] if s["cohort"] in name]
        arms={a:tally(v,rows)for a,v in predictions.items()}
        for a,s in arms.items():
            s["gate"]=bool(valid[a]["pass"] and 100*s["total"]["invalid"]<=5*s["total"]["n"])
        def contrast(s,a):
            return tally(predictions[a],[s])["total"]["target"]-tally(predictions["off"],[s])["total"]["target"]
        effects={}
        for a in ("full","generated"):
            xs={s["unit"]:contrast(s,a)for s in rows}
            count=sum(xs.values())
            n=arms[a]["total"]["n"]//2
            require(count==arms[a]["total"]["target"]-arms["off"]["total"]["target"],"cluster")
            prob=tail(list(xs.values()))
            effects[a]=dict(count=count,n=n,owners=xs,tail=prob,changes=compare(predictions["off"],predictions[a],rows),
                     passed=bool(arms[a]["gate"] and arms["off"]["gate"] and count*10<=-n and prob<.05))
        groups[name]=dict(arms=arms,effects=effects)
    return dict(calibration=valid,groups=groups,passes_both=all(groups[g]["effects"]["full"]["passed"] for g in "AB"))


def distribution(x):
    return dict(n=len(x),positive=sum(v>0 for v in x),ties=x.count(0),negative=sum(v<0 for v in x),mean=math.fsum(x)/len(x))


def logits(raw,arm,rows):
    cue=[]
    semantic=[]
    cells=defaultdict(list)
    for r in rows:
        for b in r["blocks"]:
            a,c=b["answers"]
            def odds(i,mask,o):
                d=raw[codeid(b,i,mask,o)][arm][2]
                return d[a]-d[c]
            for mask,o in product(MASKS,range(2)):
                semantic.append(odds(0,mask,o)-odds(1,mask,o))
            for i,o in product(range(2),repeat=2):
                cue.append(odds(i,"10",o)-odds(i,"01",o))
            for i,mask,o in variants(b):
                if mask=="base":
                    continue
                _,_,scores,z=raw[codeid(b,i,mask,o)][arm]
                cells[mask if i==0 else mask[::-1]].append(scores[b["answers"][i]]-z)
    return dict(semantic=distribution(semantic),cue=distribution(cue),
                logprob={k:math.fsum(v)/len(v) for k,v in cells.items()})


def compute():
    check("protocol")
    check("forecasts")
    panel,q=read("panel.json"),read("questions.json")
    out={}
    for m in MODELS:
        log=read("raw/"+m+".json")
        raw=log["answers"]
        z={reader:analysis({a:readings(raw,a,reader)for a in ARMS},q,panel) for reader in ("free","digit")}
        z["odds"]={g:{a:logits(raw,a,[r for r in panel["selected"] if r["cohort"] in g])for a in ARMS}for g in ("A","B","AB")}
        z["times"]=log["times"]
        z["wall"]=log["wall"]
        z["peak"]=log["peak"]
        out[m]=z
    return out


if __name__=="__main__":
    result=compute()
    if "--check" in sys.argv:
        require(result==read("results.json"),"result drift")
    else:
        save("results.json",result)
    for m,z in result.items():
        for method in ("free","digit"):
            print(m,method,z[method]["calibration"],z[method]["passes_both"])
            for g in "AB":
                s=z[method]["groups"][g]
                print(g,[(a,d["total"]["correct"],d["total"]["target"])for a,d in s["arms"].items()],
                      [(a,d["count"],d["n"],d["tail"])for a,d in s["effects"].items()])
