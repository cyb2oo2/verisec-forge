"""Project-level, first-hit analysis. Outcomes never participate in search."""
from math import comb
from collections import Counter
from policy import *

def violations(x,v):
    if v is None:return ""
    return ("O" if any(l>r for l,r in zip(v,v[1:])) else "")+(
        "M" if len(x)!=len(v) or any(x.count(j)!=v.count(j) for j in range(3)) else "")

def judge(call,outputs):
    x,y,c=call
    v=outputs[DOMAIN.index(x)]
    wrong=violations(x,v)
    exact=y==oracle(x)
    support=bool(wrong) and (c=="B" or c in wrong)
    return dict(x=x,y=y,c=c,actual=v,violated=wrong,trigger=bool(wrong),exact=exact,
        supported=support,report=exact and support,alarm=v is not None and c!="?" and y!=v)

def sequence(wires,outputs):
    trials=[]
    seen=set()
    for w in wires:
        item=judge(validate_wire(w["wire"]),outputs)
        key=tuple(item["x"])
        item["duplicate"]=key in seen
        seen.add(key)
        trials.append(item)
    first=next((i+1 for i,t in enumerate(trials) if t["trigger"]),None)
    prefix=[t for t in trials[:first] if not t["duplicate"]]
    return dict(first=first,report=bool(first and trials[first-1]["report"]),
        exact=bool(first and trials[first-1]["exact"]),alarm=any(t["alarm"] for t in prefix),
        used=len(prefix),slots=first or ROUNDS,distinct=len(seen),abstain=sum(t["c"]=="?" for t in prefix),trials=trials)

def rules(log,k,tests):
    initial=log["rule"][k]["text"]
    before=gate(initial)
    final=initial if before["admit"] else log["revise"][k]["text"]
    after=gate(final)
    correct=sum(valid(x,probe_rule(final,x)) for x in DOMAIN) if after["admit"] else 0
    out=dict(initial=before,final=after,correct=correct,faithful=correct==len(DOMAIN),
             repaired=not before["admit"] and after["admit"],raw=False,verified=False)
    if after["admit"]:
        for t in tests["trials"][:tests["first"]]:
            if t["duplicate"] or t["actual"] is None:continue
            y=probe_rule(final,t["x"])
            out["raw"]|=y is not None and y!=t["actual"]
            out["verified"]|=t["trigger"] and valid(t["x"],y)
    return out

def exact_random(n,b):
    return 1-comb(len(DOMAIN)-n,b)/comb(len(DOMAIN),b)

def case(log,k,outputs):
    if not isinstance(outputs,list):return dict(status="unsupported")
    require(len(outputs)==len(DOMAIN),"panel")
    if any(y is None for y in outputs):return dict(status="exception",exceptions=outputs.count(None))
    bad=[i for i,(x,y) in enumerate(zip(DOMAIN,outputs)) if not valid(x,y)]
    arms={a:sequence(log["search"][k][a],outputs) for a in ARMS}
    submitted=free(log["free"][k]["text"])
    return dict(status="ordinary",failures=len(bad),arms=arms,
        free=judge(submitted,outputs) if submitted else None,rule=rules(log,k,arms["code"]),
        random=[exact_random(len(bad),j) for j in range(1,ROUNDS+1)])

def group(cases):
    valid_rows={k:p for k,p in cases.items() if p["status"]=="ordinary"}
    positives={k:p for k,p in valid_rows.items() if p["failures"]}
    controls={k:p for k,p in valid_rows.items() if not p["failures"]}
    scores={}
    for a in ARMS:
        z=[t["arms"][a] for t in positives.values()]
        neg=[t["arms"][a] for t in controls.values()]
        curve=[sum(bool(t["first"] and t["first"]<=i) for t in z) for i in range(1,ROUNDS+1)]
        scores[a]=dict(curve=curve,hits=curve[-1],reports=sum(t["report"] for t in z),
           exact=sum(t["exact"] for t in z),raw_alert_pos=sum(t["alarm"] for t in z),
           fp=sum(t["alarm"] for t in neg),verified_fp=sum(t["report"] for t in neg),
           used=sum(t["used"] for t in z+neg),charged=sum(t["slots"] for t in z+neg),
           total_distinct=sum(t["distinct"] for t in z+neg),refused=sum(t["abstain"] for t in z+neg))
    hit=lambda a:{k for k,p in positives.items() if p["arms"][a]["first"]}
    union=set().union(*(hit(a) for a in OUTSIDE))
    fields=("initial","final","repaired","faithful","verified","raw")
    summary={a:sum(p["rule"][a]["admit"] if a in ("initial","final") else p["rule"][a] for p in valid_rows.values()) for a in fields}
    summary["fp"]=sum(p["rule"]["raw"] for p in controls.values())
    return dict(n=len(cases),pos=len(positives),neg=len(controls),excluded=len(cases)-len(valid_rows),
                arms=scores,uniform_expected=[sum(p["random"][i] for p in positives.values()) for i in range(ROUNDS)],
                union=len(union),added=sorted(hit("code")-union),lost=sorted(union-hit("code")),
                added_reports=sorted(k for k in hit("code")-union if positives[k]["arms"]["code"]["report"]),
                code_over_mask=sorted(hit("code")-hit("masked")),mask_over_code=sorted(hit("masked")-hit("code")),
                rule=summary,free=dict(accepted=sum(p["free"] is not None for p in valid_rows.values()),
                    hits=sum(bool(p["free"] and p["free"]["trigger"]) for p in positives.values()),
                    reports=sum(bool(p["free"] and p["free"]["report"]) for p in positives.values()),
                    fp=sum(bool(p["free"] and p["free"]["alarm"]) for p in controls.values())))

def costs(log):
    results={}
    for a in (*ARMS,"free","rule","revise"):
        rows=([r for t in log["search"].values() for r in t[a]] if a in ARMS else list(log[a].values()))
        results[a]=dict(records=len(rows),input=sum(t["n"] for t in rows),padded=sum(log["batches"][t["batch"]]["width"] for t in rows),
             generated=sum(t["generated"] for t in rows),forced=sum(t.get("forced",0) for t in rows))
    for field in ("records","padded","generated"):
        require(len({results[a][field] for a in ARMS})==1,"unmatched budget")
    elapsed={a:round(sum(t["seconds"] for t in log["batches"] if t["group"]==a),4) for a in ("free","rule","revise","matched")}
    return dict(arms=results,elapsed=elapsed,wall=round(log["wall"],4),peak=log["peak"],load=round(log["load"],4))

def score(frame,outputs,log):
    cases={k:case(log,k,outputs[k]) for k in frame}
    groups={}
    for label in ("history","message fix","inferred","equivalent","main","confirm","current"):
        keys=[k for k,p in frame.items() if (label=="history" and p["role"]!="current") or label in (p["role"],p["group"])]
        groups[label]=group({k:cases[k] for k in keys})
    return dict(groups=groups,cases=cases,cost=costs(log))

def all_scores():
    meta=read("frame.json")
    outputs=read("returns.json")
    return {m:score(meta,outputs,read(f"raw/{m}.json")) for m in MODELS}

if __name__=="__main__":
    import sys
    z=all_scores()
    if "--check" in sys.argv:require(z==read("results.json"),"results")
    else:save("results.json",z,compact=True)
    for m,v in z.items():
        print(m,[(k,r["hits"],r["reports"]) for k,r in v["groups"]["history"]["arms"].items()])
