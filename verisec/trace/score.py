"""Paired evaluation with invalid responses retained. The project pair is the randomization unit."""
import math
import re
from itertools import product
from collections import Counter,defaultdict
from probe import LAYERS,PRIMARY,REPEATS
from common import *


def parse(text,word):
    pat=r"(yes|no)[.!]?" if word else r"([+-]?[0-9]{1,6})[.]?"
    match=re.fullmatch(pat,text.strip(),re.I|re.ASCII)
    if not match:
        return None
    return int(match[1].lower()=="yes") if word else int(match[1])


def readout(log,k,mode):
    if mode=="free":
        return parse(log["free"][k][0],k in log["scores"])
    z=log["scores"][k]
    if mode=="first_token":
        return int(z[1][0]>z[0][0])
    require(mode=="sequence","reader")
    return int(sum(z[1])>sum(z[0]))


def calibration(log, entries, mode, task):
    counts={}
    for group in ("copy","arithmetic"):
        rows=[(k,v["answer"]) for k,v in entries.items() if v["group"]==group and v["task"]==task]
        q=[readout(log,k,mode) for k,t in rows]
        counts[group]=dict(n=len(rows),valid=sum(t is not None for t in q),
                           correct=sum(t==u for t,(k,u) in zip(q,rows)))
    counts["gate"]=(counts["copy"]["correct"]>=11 and counts["arithmetic"]["correct"]>=18
                    and counts["copy"]["valid"]+counts["arithmetic"]["valid"]>=32)
    return counts


def paired(rows, answers):
    groups=defaultdict(list)
    cluster=Counter()
    byfamily=defaultdict(list)
    cells=Counter()
    for q,pred in zip(rows,answers,strict=True):
        ok=pred==q["answer"]
        groups[q["block"]].append(ok)
        cluster[q["pair"]]+=int(ok)-int(pred==1-q["answer"])
        byfamily[q["family"]].append(ok)
        cells[str(q["answer"])+("!" if pred is None else str(pred))]+=1
    hits=sum(cells[s] for s in ("00","11"))
    swapped=cells["01"]+cells["10"]
    invalid=cells["0!"]+cells["1!"]
    require(hits+swapped+invalid==len(rows) and sum(cluster.values())==hits-swapped,"pairing")
    flips=[abs(sum(a*b for a,b in zip(cluster.values(),sg))) for sg in product((-1,1),repeat=len(cluster))]
    return dict(n=len(rows),correct=hits,swapped=swapped,invalid=invalid,yes=cells["11"],no=cells["00"],
                fp=cells["01"],miss=cells["10"]+cells["1!"],all4=sum(all(v) for v in groups.values()),
                blocks=len(groups),cluster=dict(cluster),
                families={k:[sum(v),len(v)] for k,v in sorted(byfamily.items())},
                tail=sum(x>=abs(hits-swapped) for x in flips)/len(flips))


def exact(a,b):
    require(len(a)==len(b),"value alignment")
    return dict(correct=sum(x==y for x,y in zip(a,b)),n=len(a),invalid=a.count(None))


def transition(base,new,gold):
    return dict(recover=sum(a!=t and b==t for a,b,t in zip(base,new,gold)),
                lose=sum(a==t and b!=t for a,b,t in zip(base,new,gold)),
                both=sum(a==b==t for a,b,t in zip(base,new,gold)))


def score(log,probe,catalog):
    items=catalog["entries"]
    ids=probe["ids"]
    rows=[catalog["cases"][k] for k in ids]
    require(all(t["split"]=="test" for t in rows),"held out")
    y=[t["answer"] for t in rows]
    expected=[q["result"] for q in rows]
    gates={n:calibration(log,items,m,t) for n,m,t in (
        ("word","free","verdict"),("number","free","value"),("sequence","sequence","verdict"))}
    result={}
    def extract(task,mode="free"):
        return [readout(log,q["ids"][task],mode) for q in rows]
    preds={m:extract("verdict",m) for m in ("free","first_token","sequence")}
    preds["given_free"]=extract("given")
    preds["given_sequence"]=extract("given","sequence")
    preds["always_yes"]=[1]*len(rows)
    val=extract("value")
    preds["numeric_gate"]=[int(a==q["claim"]) if a is not None else None for a,q in zip(val,rows)]
    layers=probe["readers"]
    values={"value":exact(val,expected)}
    for layer,v in layers.items():
        preds[layer]=v["binary"]
        if "number" in v:
            values[layer]=exact(v["number"],expected)
    for key,p in preds.items():
        result[key]=paired(rows,p)
    p=layers[PRIMARY]
    original=result[PRIMARY]["correct"]
    placebo=[sum(int(a)==b for a,b in zip(s,y,strict=True)) for s in p["null"]]
    require(len(placebo)==REPEATS,"placebo count")
    null=dict(mean=sum(placebo)/len(placebo),min=min(placebo),max=max(placebo),
              tail=(1+sum(n>=original for n in placebo))/(1+len(placebo)))
    seen=[r in probe["train_values"] for r in expected]
    values["seen_only"]=exact([a for a,s in zip(p["number"],seen) if s],[a for a,s in zip(expected,seen) if s])
    # These are separate prompts, not an autoregressive execution history.
    stages={"first":0,"second":1,"last":-1}
    watches={a:extract(a) for a in stages}
    truth={a:[q["states"][i] for q in rows] for a,i in stages.items()}
    timeline={a:exact(watches[a],truth[a]) for a in stages}
    faithful=[]
    for h,q in enumerate(rows):
        failure="none"
        for a in stages:
            if watches[a][h]!=truth[a][h]:
                failure=a+("_invalid" if watches[a][h] is None else "")
                break
        else:
            if val[h]!=expected[h]:
                failure="value" if val[h] is not None else "value_invalid"
        faithful.append(failure)
    trials={key:dict(verdict={a:preds[a][i] for a in preds},value=val[i],probe_value=p["number"][i],
                     trace={a:watches[a][i] for a in stages},first_disagreement=faithful[i])
            for i,key in enumerate(ids)}
    gaps={a:transition(preds["free"],preds[a],y) for a in ("sequence","given_free","numeric_gate",PRIMARY)}
    gaps["value_to_probe"]=transition(val,p["number"],expected)
    gaps["sequence_to_probe"]=transition(preds["sequence"],preds[PRIMARY],y)
    gaps["sequence_to_given"]=transition(preds["sequence"],preds["given_sequence"],y)
    return dict(gates=gates,paired=result,values=values,timeline=timeline,
                first_disagreement=dict(Counter(faithful)),last_equals_result=sum(a==b for a,b in zip(truth["last"],expected)),
                null=null,gaps=gaps,trials=trials,wall=log["wall"],peak=log["peak"],times=log["times"])


def compute():
    catalog=read("catalog.json")
    return {m:score(read("raw/"+m+".json"),read("probes/"+m+".json"),catalog) for m in MODELS}


if __name__=="__main__":
    x=compute()
    if "--check" in sys.argv:
        require(x==read("results.json"),"results")
    else:
        save("results.json",x)
    for m,d in x.items():
        print(m,[(a,v["correct"])for a,v in d["paired"].items()],d["first_disagreement"])
