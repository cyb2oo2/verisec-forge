"""Rank tests from paired first-step digit logit vectors without inspecting either return.

A line is {"id":"case", "old":[[ten scores], logZ], "new":[[ten scores], logZ]}.
For the cheap alternative pass {"id":"case", "trace":[hits, disagreements, magnitude]}.
Requires no model package and never executes user code. Use --method local for the latter.
"""
import argparse
import math
import json
import sys


def masses(pair):
    scores,z=pair
    if len(scores)!=10 or not math.isfinite(z) or not all(math.isfinite(v)and v<=z+1e-4 for v in scores):
        raise ValueError("expected ten finite scores and full-vocabulary log normalizer")
    p=[math.exp(v-z)for v in scores]
    rest=1-math.fsum(p)
    if rest < -1e-4:
        raise ValueError("inconsistent probabilities")
    return p+[max(0.,rest)]


def shift(old,new):
    return round(math.fsum(abs(a-b)for a,b in zip(masses(old),masses(new)))/2,9)


def rank(rows,method="shift"):
    seen={}
    for r in rows:
        k=r["id"]
        if not isinstance(k,str) or not k or k in seen:
            raise ValueError("unique nonempty string IDs required")
        if method=="shift":
            value=shift(r["old"],r["new"])
        elif method=="local":
            hits,value,amount=r["trace"]
            if type(hits)!=int or type(value)!=int or not 0<=value<=hits or not math.isfinite(amount)or amount<0:
                raise ValueError("invalid trace")
        else:
            raise ValueError("method")
        seen[k]=value
    return [dict(id=k,score=seen[k]) for k in sorted(seen,key=lambda k:(-seen[k],k))]


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("path",nargs="?",type=argparse.FileType("r",encoding="utf8"),default=sys.stdin)
    cli.add_argument("--method",choices=("local","shift"),default="shift")
    cli.add_argument("-k",type=int,required=True)
    args=cli.parse_args()
    ranked=rank([json.loads(s)for s in args.path],args.method)
    if not 1<=args.k<=len(ranked):
        cli.error("insufficient rows or invalid budget")
    for row in ranked[:args.k]:
        print(json.dumps(row))
