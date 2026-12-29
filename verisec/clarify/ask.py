"""Suggest a clarification from JSON forecasts without running candidate code or knowing the answer."""
import argparse
import json
from collections import Counter
from math import fsum,log2
from pathlib import Path
from utils import encode,require,read
from family import Panel,PROJECTS,OLD,CLOSED
from score import records


def entropy(values):
    n=len(values)
    return fsum(-a/n*log2(a/n) for a in Counter(values).values())


def suggest(d):
    """Each row predicts target then each question. A cell with no value means unavailable."""
    names=d["questions"]
    require(all(isinstance(q,str) and q.strip() for q in names) and len(set(names))==len(names),"question IDs")
    require(all(len(row)==len(names)+1 for row in d["rows"]),"matrix shape")
    require(set(d.get("answers",{}))<=set(names),"unknown answer")
    # Cells are wrapped so null is a normal value, distinct from unavailable.
    def packed(cell):
        require(isinstance(cell,dict) and set(cell) in (set(),{"value"}),"invalid cell")
        return encode(cell)
    rows=list(dict.fromkeys(tuple(map(packed,r)) for r in d["rows"]))
    remaining=[q for q in names if q not in d.get("answers",{})]
    left=[r for r in rows if all(r[names.index(q)+1]==encode(dict(value=a)) for q,a in d.get("answers",{}).items())]
    targets={r[0] for r in left}
    out=dict(survivors=len(left),alternatives=len(targets),ranking=[])
    if not left:return dict(out,status="refuted",next=None)
    if len(targets)==1:
        v=json.loads(next(iter(targets)))
        if "value" in v:
            return dict(out,status="conditional",prediction=v["value"],next=None)
    scores=[]
    for q in remaining:
        col=names.index(q)+1
        z=[r[col] for r in left]
        residual=0
        for v,n in Counter(z).items():
            residual+=n/len(left)*entropy([r[0] for r in left if r[col]==v])
        gain=entropy([r[0] for r in left])-residual
        scores.append(dict(question=q,bits=round(gain,9),response_bits=round(entropy(z),9)))
    out["ranking"]=sorted(scores,key=lambda z:(-z["bits"],-z["response_bits"],z["question"]))
    pick=out["ranking"][0] if scores else None
    return dict(out,status="ambiguous",next=pick["question"] if pick and pick["response_bits"]>0 else None)


def example(k,t,mode,asked):
    p=Panel(k,records())
    require(p.eligible,k)
    s=p.space(t,mode)
    require(set(asked)<=set(s.menu) and len(set(asked))==len(asked),"invalid questions")
    def cell(q,i):
        value=s.values[q][s.at(i,q)]
        return {} if value is None else {"value":json.loads(value)}
    return dict(questions=list(map(str,s.menu)),rows=[[cell(q,i) for q in s.axes] for i in s.population],
                answers={str(q):json.loads(p.y[q]) for q in asked})


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    src=parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--example",choices=list(PROJECTS))
    src.add_argument("--file",type=Path)
    parser.add_argument("--target",type=int,choices=(1,2),default=1)
    parser.add_argument("--mode",choices=(OLD,CLOSED),default=OLD)
    parser.add_argument("--asked",type=int,nargs="*",default=[])
    args=parser.parse_args()
    if args.example:
        d=example(args.example,args.target,args.mode,args.asked)
        inputs=[r["args"] for r in PROJECTS[args.example]["calls"]]
        extra=dict(target=inputs[args.target],menu={q:inputs[int(q)] for q in d["questions"]})
    else:
        d=json.loads(args.file.read_bytes())
        extra={}
    print(json.dumps(dict(**extra,**suggest(d)),indent=2,ensure_ascii=True))
