"""CPU-only paired scoring and replay. No production code or model runtime needed."""
import argparse
from collections import Counter
import itertools
import math
from time import perf_counter_ns
from statistics import mean
from core import read,write,digest,check
from design import CASES,suite
from expressions import parse
from policies import decide,certify
from generate import prompt,VIEWS
from diagnostic import choose,menu,decode,open_text

SILENT=list(CASES)[:8]
DIRECT=["cursor","calendar","clock","interval","factor"]
SIDES=("base","fixed")

def load():
    parent=check("protocol.lock.json")
    check("decisions.lock.json")
    route=check("supplement.lock.json")
    check("routes.lock.json")
    plans={m:(m,{k:"" for k in CASES}) for m in ("crash","shape","review")}
    costs={}
    formats={}
    for model in read("models.json"):
        primary=read(f"raw/{model}.json")
        supp=read(f"bounded/{model}.json")
        assert primary["protocol"]==parent and supp["lock"]==route
        for view in VIEWS:
            for stage,artifact in [("main",primary),("menu",supp)]+([("expr",supp)] if model=="Q7" else []):
                rows=[r for r in artifact["rows"] if r["view"]==view]
                assert [r["case"] for r in rows]==list(CASES)
                texts={}
                for r in rows:
                    k=r["case"]
                    if stage=="main":
                        assert r["prompt"]==digest(prompt(k,view))
                    else:
                        selected=[]
                        for task in "PMS":
                            scores=r["steps"][task]["scores"]
                            choices=menu(k,task)
                            assert len(scores)==len(choices) and all(len(v)==len(choices) for v in scores)
                            selected.append(choices[choose(scores)])
                        assert decode(*selected)==r["text"]
                        if stage=="expr":
                            assert r["source"]==selected[2]
                            assert r["transform"]==(selected[1][0] if selected[1]!="?" else None)
                    texts[k]=open_text(r) if stage=="expr" else r["text"]
                key=f"{stage}/{model}/{view}"
                formats[key]=dict(Counter(parse(t,m)["status"] for t in texts.values() for m in "PM"))
                for name in ("model","hybrid"):
                    plans[key+"/"+name]=(name,texts)
                if stage=="main":
                    batches=[r for r in primary["batches"] if r["view"]==view]
                    tok=sum(r["tokens_in"] for r in rows)
                    out=sum(r["tokens_out"] for r in rows)
                    seconds=sum(r["seconds"] for r in batches)
                else:
                    steps=[t for r in rows for t in r["steps"].values()]
                    extra=[b for b in artifact["open_batches"] if b["view"]==view] if stage=="expr" else []
                    seconds=sum(t["seconds"] for t in steps+extra)
                    tok=sum(t["tokens"] for t in steps+extra)
                    out=sum(t["out"] for r in rows for t in r["open"].values()) if extra else 0
                costs[key]=dict(seconds=seconds,input_tokens=tok,generated_tokens=out,
                    scored_positions=sum(len(t["scores"]) for t in steps) if stage!="main" else 0)
    return plans,costs,formats

def wilson(x,n):
    if n==0:
        return None
    z=1.959963984540054
    p=x/n
    d=1+z*z/n
    center=(p+z*z/(2*n))/d
    radius=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return [max(0.,round(center-radius,6)),min(1.,round(center+radius,6))]

def pair(k,obs,method,text):
    decisions={s:decide(k,obs[s],method,text) for s in SIDES}
    return dict(**decisions,verified=certify(decisions["base"],decisions["fixed"]))

def summarize(pairs):
    pos=[k for k,r in pairs.items() if r["verified"]]
    raw=[k for k,r in pairs.items() if r["base"]["alerts"]]
    neg=[k for k,r in pairs.items() if r["fixed"]["alerts"]]
    abstain=[sum(r[s]["verdict"]=="abstain" for r in pairs.values()) for s in SIDES]
    silent=sum(k in SILENT for k in pos)
    direct=sum(k in DIRECT for k in pos)
    n=len(pairs)
    return dict(silent=silent,direct=direct,certified=len(pos),raw=len(raw),fp=len(neg),fn=n-len(pos),
        abstain=abstain,coverage=1-sum(abstain)/(2*n),
        yield_ratio=len(pos)/(len(raw)+len(neg)) if raw or neg else None,
        projects=pos,controls=neg,uncertified=[k for k in raw if k not in pos],
        intervals=dict(silent=wilson(silent,8),direct=wilson(direct,5),all=wilson(len(pos),n),fp=wilson(len(neg),n)))

def exact_random(t):
    """Average counts over independent choices within project. No Monte Carlo uncertainty."""
    result={}
    for method in ("model","hybrid"):
        values=[]
        for k,o in t.items():
            records=[pair(k,o,method,decode(*choices)) for choices in itertools.product(*(menu(k,z) for z in "PMS"))]
            values.append(dict(case=k,n=len(records),certified=mean(bool(r["verified"]) for r in records),
                raw=mean(bool(r["base"]["alerts"]) for r in records),
                fp=mean(bool(r["fixed"]["alerts"]) for r in records)))
        result[method]=dict(silent=sum(r["certified"] for r in values if r["case"] in SILENT),
            direct=sum(r["certified"] for r in values if r["case"] in DIRECT),
            **{f:sum(r[f] for r in values) for f in ("certified","raw","fp")},cases=values)
    return result

def paired(a,b):
    def stats(field,scope):
        x,y=set(a[field]) & set(scope),set(b[field]) & set(scope)
        u,v=len(x-y),len(y-x)
        p=min(1,2*sum(math.comb(u+v,i) for i in range(min(u,v)+1))/2**(u+v))
        return dict(only_left=sorted(x-y),only_right=sorted(y-x),ties=len(scope)-u-v,p_exact=p)
    return {"silent":stats("projects",SILENT),"all":stats("projects",CASES),"fp":stats("controls",CASES)}

def validate(obs):
    seed=read("decisions.lock.json")["seed"]
    assert seed==obs["seed"] and len(obs["trials"])==9
    for i,trial in enumerate(obs["trials"]):
        slates=suite(seed+i)
        assert list(trial)==list(CASES)
        for k,o in trial.items():
            for side in SIDES:
                assert [[v["x"] for v in g] for g in o[side]]==slates[k]
                for g in o[side]:
                    for x in g:
                        assert x["ns"]>=0
                        assert "exception" not in x or (k not in SILENT and side=="base")
                        if "v" in x:
                            assert type(x["v"]).__name__==x["type"]
            assert any(a.get("type")!=b.get("type") or a.get("v")!=b.get("v")
                       for ag,bg in zip(o["base"],o["fixed"]) for a,b in zip(ag,bg))
    for k,r in obs["audit"].items():
        def agrees(x):
            return type(x.get("v"))==type(r["expected"]) and x["v"]==r["expected"]
        assert agrees(r["fixed"]) and not agrees(r["base"]),k

def score():
    plans,costs,formats=load()
    obs=read("observations.json")
    validate(obs)
    details={}
    tables=[]
    times={}
    for i,t in enumerate(obs["trials"]):
        table={}
        for key,(method,texts) in plans.items():
            start=perf_counter_ns()
            pairs={k:pair(k,t[k],method,texts[k]) for k in CASES}
            if i==0:
                times[key]=perf_counter_ns()-start
                details[key]=pairs
            table[key]=summarize(pairs)
        tables.append(table)
    primary=tables[0]
    comparisons={}
    for key,a in primary.items():
        if "/" in key and "/full/" in key:
            for baseline in ("shape",key.replace("/full/","/api/"),key.replace("/full/","/swap/")):
                comparisons[key+" vs "+baseline]=paired(a,primary[baseline])
    transfer={key:dict(silent=[t[key]["silent"] for t in tables[1:]],fp=[t[key]["fp"] for t in tables[1:]],
        replicated=[k for k in r["projects"] if all(k in t[key]["projects"] for t in tables[1:])])
        for key,r in primary.items()}
    execution=sum(v["ns"] for p in obs["trials"][0].values() for g in p.values() for row in g for v in row)
    return dict(primary=primary,formats=formats,execution_ns=execution,cost=costs,
        transfer=transfer,contrasts=comparisons,random=exact_random(obs["trials"][0])),details,times

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--record",action="store_true")
    args=p.parse_args()
    results,details,ns=score()
    if args.record:
        write("results.json",results)
        write("decisions.json",details)
        write("cpu_ns.json",ns)
    else:
        assert digest(results)==digest(read("results.json"))
        assert digest(details)==digest(read("decisions.json"))
    print("Recomputed",len(details),"policies on 9 matched slates.")
