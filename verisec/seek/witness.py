"""Replay the finite panel, transfer a frozen input sequence, or check a return supplied as JSON."""
from score import *
import argparse

def evidence(x,v):
    require(type(x) is list and all(type(i) is int for i in x) and x in DOMAIN,"x outside the finite domain")
    require(type(v) is list and all(type(i) is int for i in v),"observed must be a list of integers")
    inversions=[[i,i+1] for i in range(len(v)-1) if v[i]>v[i+1]]
    delta={str(i):v.count(i)-x.count(i) for i in sorted(set(x+v)) if x.count(i)!=v.count(i)}
    clauses=("O" if inversions else "")+("M" if delta else "")
    require((not clauses)==(sorted(x)==v) and violations(x,v)==clauses,"checker disagreement")
    return dict(input=x,observed=v,expected=sorted(x),violated=clauses,
                descents=inversions,count_delta=delta)

def resolve(key,frame):
    candidates=[k for k,v in frame.items() if k==key or v["repo"]==key]
    require(len(candidates)==1,"use project ID or owner/repo from CASES.md")
    return candidates[0]

def inspect(target,m,arm,budget,donor=None):
    require(1<=budget<=4 and m in MODELS and arm in ARMS,"settings")
    frame=read("frame.json")
    k=resolve(target,frame)
    src=resolve(donor,frame) if donor else k
    outputs=read("returns.json")[k]
    require(isinstance(outputs,list) and None not in outputs,"excluded from primary evaluation")
    original=read("raw/"+m+".json")["search"][src][arm]
    ranked=sequence(original,outputs)
    rows=[]
    for j,t in enumerate(ranked["trials"][:budget]):
        proof=evidence(t["x"],t["actual"])
        rows.append(dict(slot=j+1,duplicate=t["duplicate"],**proof))
        if k==src:
            rows[-1].update(model_expected=t["y"],citation=t["c"],report=t["report"])
        if proof["violated"]:break
    bad=[(x,v) for x,v in zip(DOMAIN,outputs) if sorted(x)!=v]
    return dict(target=frame[k]["repo"],revision=frame[k]["b"],function=frame[k]["fn"],
                donor=frame[src]["repo"],model=m,arm=arm,budget=budget,
                distinct_executions=sum(not v["duplicate"] for v in rows),history=rows,
                found=bool(rows[-1]["violated"]),audit_only=dict(failures=len(bad),
                shortest_lexicographic=evidence(*bad[0]) if bad else None))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--case")
    g.add_argument("--file",type=Path,help='JSON object with integer lists "x" and "observed"')
    p.add_argument("--donor")
    p.add_argument("--model",choices=MODELS,default="Q7")
    p.add_argument("--arm",choices=ARMS,default="code")
    p.add_argument("--budget",type=int,choices=range(1,5),default=4)
    a=p.parse_args()
    if a.file:
        obj=json.loads(a.file.read_bytes())
        result=evidence(obj["x"],obj["observed"])
    else:
        check("forecasts")
        result=inspect(a.case,a.model,a.arm,a.budget,a.donor)
    print(json.dumps(result,indent=2,ensure_ascii=False))
