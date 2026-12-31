"""Prespecified estimands. Each owner contributes four matched blocks and one budget pool."""
from cohort import *
from panel import key,VIEWS
from prioritize import shift
from reader import parse,calibration,STYLES,controls,chosen,MODELS
from fractions import Fraction as F
import math


def sign_tail(xs):
    dist=Counter({0:1})
    for x in xs:
        counts=Counter()
        for y,n in dist.items():
            counts[y+x]+=n
            counts[y-x]+=n
        dist=counts
    return sum(n for y,n in dist.items() if abs(y)>=abs(sum(xs)))/2**len(xs)


def credit(scores,target,budget):
    """Exact expected positives when ties at the boundary are broken uniformly."""
    limit=sorted(scores,reverse=True)[budget-1]
    hits=sum(t for s,t in zip(scores,target,strict=True)if s>limit)
    left=budget-sum(s>limit for s in scores)
    return hits+F(left,scores.count(limit))*sum(t for s,t in zip(scores,target)if s==limit)


def contrast(x,y,a,b):
    # Extra correct calls compared with exchanging the two model predictions.
    return int(x==a)+int(y==b)-int(y==a)-int(x==b)


def block(data,b,view):
    h=b["live"]
    old=b["base"]
    new=b["change"]
    def get(i):
        return [data[key(b["id"],i,view,j)] for j in range(2)]
    changed,quiet=get(h),get(1-h)
    a,c,d,e=(parse(r[0])for r in changed+quiet)
    valid=lambda x,y:x is not None and y is not None and x!=y
    success=a==old and c==new
    stable=d==old and e==old
    scores=[shift(x[2:],y[2:])for x,y in (changed,quiet)]
    return dict(n=1,invalid=sum(x is None for x in (a,c,d,e)),old=int(a==old)+int(d==old),
                new=int(c==new)+int(e==old),gain=contrast(a,c,old,new),both=int(success),
                reverse=int(a==new and c==old),preserved=int(stable),complete=int(success and stable),
                live=int(valid(a,c)),silent=int(valid(d,e)),pick2=2*int(scores[0]>scores[1])+int(scores[0]==scores[1]))


def unit(data,s,truth):
    matched={}
    for v in VIEWS:
        counts=Counter()
        for b in s["blocks"]:
            counts.update(block(data,b,v))
        matched[v]=dict(counts)
    calls=[]
    for i in range(16):
        first,second=[key(s["tag"],i,"full",j)for j in (0,1)]
        t=truth[first]
        a,b=data[first],data[second]
        old,new=parse(a[0]),parse(b[0])
        pos=int(t["before"]!=t["after"])
        alert=int(old is not None and new is not None and old!=new)
        calls.append(dict(id=first,shift=shift(a[2:],b[2:]),local=t["trace"][1],coverage=t["trace"][0],
                        magnitude=t["trace"][2],alert=alert,random=0,changed=pos,
                        invalid=int(old is None or new is None),exact=int(old==t["before"] and new==t["after"])))
    return matched,calls


def gate(m,data):
    dev=read("dev/"+m+".json")["answers"]
    summaries={s:calibration({k:dev[s+"-"+k]for k in controls("dev")},"dev")for s in STYLES}
    held=calibration(data,"test")
    return dict(dev=summaries,style=chosen(m),test=held,passed=summaries[chosen(m)]["passed"] and held["passed"])


def decision(xs,den,gate,cut=0.10):
    if len(xs)>18:
        return dict(delta=float(sum(xs)/den),tail=None,passed=None)
    tail=sign_tail(xs)
    value=float(sum(xs)/den)
    return dict(delta=value,tail=tail,passed=bool(gate and value>=cut and tail<0.025))


def endpoints(m,data,p,t):
    gate_info=gate(m,data)
    stuff={s["unit"]:unit(data,s,t)for s in p["selected"]}
    results={}
    for group in ("A","B","AB"):
        owners=[s["unit"] for s in p["selected"]if s["cohort"]in group]
        n=len(owners)
        matched={}
        for v in VIEWS:
            z=Counter()
            for k in owners:
                z.update(stuff[k][0][v])
            matched[v]=dict(z)
        valid=gate_info["passed"] and matched["full"]["invalid"]<=.05*16*n
        gains=[stuff[k][0]["full"]["gain"]for k in owners]
        first=decision(gains,8*n,valid and matched["full"]["complete"]*10>=4*n)
        pool=[stuff[k][1]for k in owners]
        methods=("random","coverage","local","magnitude","alert","shift")
        top={method:[credit([row[method]for row in rows],[row["changed"]for row in rows],4)
                     for rows in pool]for method in methods}
        d=[x-y for x,y in zip(top["shift"],top["local"])]
        pool_valid=gate_info["passed"] and sum(r["invalid"]for rows in pool for r in rows)<=.05*16*n
        second=decision(d,4*n,pool_valid and (sum(top["shift"])-sum(top["random"]))/(4*n)>=F(1,10))
        results[group]=dict(n=n,matched=matched,valid=valid,pool_valid=pool_valid,code=first,utility=second,
            top={k:float(sum(v))for k,v in top.items()},owners={k:dict(gain=gains[i],vs_local=str(d[i]))for i,k in enumerate(owners)})
    return dict(calibration=gate_info,groups=results,replication={a:all(results[g][a]["passed"]for g in "AB")for a in ("code","utility")}),stuff
