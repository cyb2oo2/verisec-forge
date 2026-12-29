"""Secondary paired readout and exact donor assignment diagnostics. No model selection."""
import math
from collections import Counter
from copy import deepcopy
from readout import LETTERS
from score import *

def assignment(matrix):
    # Each row is one donor sequence, each column one positive target.
    n,h=len(matrix),len(matrix[0])
    require(n>=h and all(len(row)==h for row in matrix),"assignment")
    dp=Counter({(0,0):1})
    for row in matrix:
        nxt=dp.copy()
        for (mask,count),ways in dp.items():
            for j,hit in enumerate(row):
                if not ((mask>>j)&1):
                    nxt[mask | (1<<j),count+int(hit)]+=ways
        dp=nxt
    hist=[dp[(1<<h)-1,i] for i in range(h+1)]
    require(sum(hist)==math.perm(n,h),"enumeration")
    return hist

def transfer(cases,returns):
    keys=sorted(cases)
    targets=[k for k in keys if cases[k]["failures"]]
    selectors={k:[DOMAIN.index(t["x"]) for t in cases[k]["arms"]["code"]["trials"]] for k in keys}
    wrong={k:{i for i,(x,y) in enumerate(zip(DOMAIN,returns[k])) if y!=sorted(x)} for k in targets}
    a=[]
    for b in range(1,ROUNDS+1):
        matrix=[[int(bool(set(selectors[k][:b])&wrong[t])) for t in targets] for k in keys]
        own=sum(matrix[keys.index(k)][j] for j,k in enumerate(targets))
        observed=sum(bool(cases[k]["arms"]["code"]["first"] and cases[k]["arms"]["code"]["first"]<=b) for k in targets)
        require(own==observed,"diagonal")
        hist=assignment(matrix)
        mean=sum(i*v for i,v in enumerate(hist))/sum(hist)
        require(abs(mean-sum(map(sum,matrix))/len(keys))<1e-10,"marginal")
        a.append(dict(own=own,hist=hist,mean=mean,tail=sum(hist[own:])/sum(hist),
                      transferable=[sum(col) for col in zip(*matrix)]))
    return dict(targets=targets,by_budget=a,
                unique_sequences=len(set(map(tuple,selectors.values()))),
                pooled_inputs=sorted(set(i for v in selectors.values() for i in v)),
                same_as_mask=sum(all(t["x"]==u["x"] for t,u in zip(cases[k]["arms"]["code"]["trials"],
                  cases[k]["arms"]["masked"]["trials"])) for k in keys))

def decision(z,v,t):
    scores=v[t]
    table=z[t]
    require(len(scores)==4 and all(math.isfinite(n) for n in scores),"logits")
    i=max(range(4),key=lambda j:(scores[j],-table[j][-1]))
    return LETTERS[i],scores.count(scores[i])>1

def audit(m,meta,res,returns):
    raw=read("raw/"+m+".json")
    z=read("paired/"+m+".json")
    require(z["model"]==m and z["reader"]==sha((ROOT/"readout.py").read_bytes()) and
            z["forecasts"]==check("forecasts") and z["letters"]==LETTERS,"paired")
    require(set(z["rows"])==set(meta) and sum(b[0] for b in z["batches"])==len(meta)*len(ARMS)*ROUNDS,"coverage")
    require((m=="DS")== (z["canonical"]==z["split"]),"tokenization")
    totals={}
    adapted={t:deepcopy(raw["search"]) for t in ("split","canonical")}
    for arm in ARMS:
        counts=Counter()
        for k,v in z["rows"].items():
            require(set(v)==set(ARMS) and len(v[arm])==ROUNDS,"rounds")
            for j,q in enumerate(v[arm]):
                record=raw["search"][k][arm][j]
                x,y,c=validate_wire(record["wire"])
                if m=="DS":require(q["split"]==q["canonical"],"control")
                changes=c
                for t in adapted:
                    pick,tie=decision(z,q,t)
                    changes+=pick
                    if tie:counts["tie_"+t]+=1
                    adapted[t][k][arm][j]["wire"]=(dec(x)+"/"+dec(y)+"/"+pick).ljust(WIDTH,"/")
                counts[changes]+=1
        totals[arm]=dict(counts)
    def tally(arms):
        f=Counter()
        for a in arms:f.update(totals[a])
        c={k:v for k,v in f.items() if len(k)==3}
        return dict(n=sum(c.values()),changed=sum(n for s,n in c.items() if s[1]!=s[2]),
            drift=sum(n for s,n in c.items() if s[0]!=s[1]),
            letters=[dict(Counter({x:sum(n for s,n in c.items() if s[j]==x) for x in LETTERS})) for j in range(3)],
            ties=[f["tie_"+t] for t in adapted])
    out=dict(arms=totals,all=tally(ARMS),code=tally(["code"]))
    for groupname in ("history","current"):
        cases={k:v for k,v in res["cases"].items() if v["status"]=="ordinary" and
              ((groupname=="current")==(meta[k]["role"]=="current"))}
        groupout=dict(transfer=transfer(cases,returns))
        for name,logs in adapted.items():
            groupout[name]={}
            for arm in ARMS:
                bykey={k:sequence(logs[k][arm],returns[k]) for k in cases}
                require(all(a["first"]==cases[k]["arms"][arm]["first"] for k,a in bykey.items()),"inputs changed")
                hit=[k for k,a in bykey.items() if a["report"]]
                strict=[k for k in hit if (lambda t:t["c"]==t["violated"] or
                     (t["c"]=="B" and t["violated"]=="OM"))(bykey[k]["trials"][bykey[k]["first"]-1])]
                groupout[name][arm]=dict(reports=hit,exact_clause=strict,
                    fp=[k for k,a in bykey.items() if not cases[k]["failures"] and a["alarm"]],
                    refuses=sum(a["abstain"] for a in bykey.values()))
        out[groupname]=groupout
    return out

def compute():
    results=read("results.json")
    meta=read("frame.json")
    returns=read("returns.json")
    return {m:audit(m,meta,results[m],returns) for m in MODELS}

if __name__=="__main__":
    import sys
    v=compute()
    if "--check" in sys.argv:require(v==read("diagnostics.json"),"derived")
    else:save("diagnostics.json",v)
    for m,d in v.items():
        print(m,d["all"],d["history"]["transfer"]["by_budget"][-1])
        print(d["history"]["canonical"]["code"])
