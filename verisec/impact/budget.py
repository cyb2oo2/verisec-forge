"""Backtest alternative test orderings on completed runs without importing any project.

One JSON object per line. Fields are group (change ID), id (test), changed (boolean),
scores (map from policy to risk). Higher risk runs first. Exact ties are averaged.
No model or outside packages required. No test code is executed.
"""
from collections import defaultdict
from fractions import Fraction as F
import argparse
import json
import math
from pathlib import Path


def cutoff(scores,labels,k):
    threshold=sorted(scores,reverse=True)[k-1]
    sure=[y for x,y in zip(scores,labels) if x>threshold]
    tied=[y for x,y in zip(scores,labels) if x==threshold]
    remaining=k-len(sure)
    n=len(tied)
    credit=sum(sure)+F(sum(tied)*remaining,n)
    miss=F(0) if sum(sure) else F(math.comb(n-sum(tied),remaining),math.comb(n,remaining))
    return credit,1-miss


def assess(rows,k):
    if type(k)!=int or k<1:
        raise ValueError("positive integer budget required")
    groups=defaultdict(dict)
    methods=None
    for line in rows:
        v=json.loads(line)
        g,t,vote,s=v["group"],v["id"],v["changed"],v["scores"]
        if not (type(g)==type(t)==str and g and t and type(vote)==bool and type(s)==dict and t not in groups[g]):
            raise ValueError("expected unique string test IDs per group and boolean outcomes")
        if not s or "uniform" in s or any(type(x)not in (int,float) or not math.isfinite(x)for x in s.values()):
            raise ValueError("finite risk scores required, uniform is reserved")
        if methods is None:
            methods=sorted(s)
        if methods!=sorted(s):
            raise ValueError("inconsistent methods")
        groups[g][t]=vote,dict(s,uniform=0)
    if not groups or min(map(len,groups.values()))<k:
        raise ValueError("insufficient tests")
    changes=sum(sum(v for v,_ in cases.values())for cases in groups.values())
    affected=sum(any(v for v,_ in cases.values())for cases in groups.values())
    n=sum(map(len,groups.values()))
    run=k*len(groups)
    ceiling=sum(min(k,sum(v for v,_ in cases.values())) for cases in groups.values())
    out={}
    for method in ["uniform",*methods]:
        hits=found=F(0)
        for cases in groups.values():
            scores=[s[method]for _,s in cases.values()]
            labels=[y for y,_ in cases.values()]
            a,b=cutoff(scores,labels,k)
            hits+=a
            found+=b
        out[method]=dict(hits=float(hits),missed=float(changes-hits),precision=float(hits/run),
                         recall=float(hits/changes)if changes else None,groups_found=float(found),
                         groups_missed=float(affected-found))
    return dict(groups=len(groups),k=k,affected=affected,tests=n,changed=changes,run=run,
                maximum_hits=ceiling,policies=out)


def archive():
    from endpoints import read,key,MODELS,shift
    from lexical import fit
    p=read("panel.json")
    t=read("truth.json")
    baselines=fit(p,t,read("features.json"))
    logs={m:read("raw/"+m+".json")["answers"] for m in MODELS}
    for s in p["selected"]:
        for i in range(16):
            a,b=[key(s["tag"],i,"full",j)for j in range(2)]
            v=t[a]
            scores={m:shift(z[a][2:],z[b][2:])for m,z in logs.items()}
            scores.update({name:pred[a]["risk"]for name,pred in baselines.items()})
            scores.update(local=v["trace"][1],magnitude=v["trace"][2],coverage=v["trace"][0])
            yield dict(group=s["unit"],id=a,changed=v["before"]!=v["after"],scores=scores)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("path",type=Path)
    cli.add_argument("-k",type=int,default=4)
    cli.add_argument("--export-study",action="store_true")
    args=cli.parse_args()
    if args.export_study:
        with args.path.open("xb")as fp:
            for row in archive():
                fp.write(json.dumps(row,sort_keys=True).encode()+b"\n")
    z=assess(args.path.read_bytes().splitlines(),args.k)
    print(json.dumps(z,ensure_ascii=False,indent=2))
