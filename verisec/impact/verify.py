"""Offline audit with an independent calculation of both owner-level contrasts."""
from endpoints import *
from panel import rows,inputs,allocate,frame,labels
from harvest import old
from math import lcm
from itertools import accumulate
import re


def design():
    check("protocol")
    p=read("panel.json")
    cohort=frame()
    require(set(cohort)==set(p["tips"]) and len(cohort)==155 and all(p["tips"].values()),"pins")
    r=p["roster"]
    require(len(r)==512 and len(set(u["repo"]for u in r.values()))==109,"sources")
    candidates=read("allocation.json")
    selected=allocate(r,candidates,n=4,goal=20,cap=6)
    inputs(selected,r)
    require(selected==p["selected"],"allocation")
    require(Counter(s["cohort"]for s in selected)==dict(A=12,B=18),"split")
    previous=old()
    t=read("truth.json")
    ids=set(controls("test"))
    require(len(t)==720 and not set(controls("dev"))&ids,"pool")
    sets=[set()for _ in range(4)]
    used=set()
    for s in selected:
        k=s["unit"]
        row=r[k]
        require(row["view"]not in previous and p["tips"][row["repo"]]==row["rev"],"pin")
        a=row["attempts"][s["idx"]]
        require(a["status"]=="eligible" and row["status"]=="checked","selected edit")
        require(s["cohort"]==cohort[row["repo"]],"cohort")
        for seen,x in zip(sets,[owner(row["repo"]),row["shape"],a["out"],a["code"]]):
            require(x not in seen,"repeated owner, shape or edited vector")
            seen.add(x)
        for b in s["blocks"]:
            x,y=b["inputs"]
            require(x!=y and sorted(x)==sorted(y) and [i<0 for i in x]==[j<0 for j in y],"input match")
            for i in (0,1):
                v=t[key(b["id"],i,"full",0)]
                require(v["before"]==b["base"] and v["after"]==(b["change"]if i==b["live"]else b["base"]),"roles")
            require(b["change"]!=b["base"] and {b["base"],b["change"]}<=set(range(10)),"digits")
        for label,i,x,views in rows(s):
            require(tuple(x)not in used,"duplicate input")
            used.add(tuple(x))
            v=t[key(label,i,"full",0)]
            require(v["before"]==labels(row["family"])[tuple(x)],"independent specification")
            hits,count,mag=v["trace"]
            require(0<=count<=hits and mag>=0,"old trace")
            for view in views:
                for j in (0,1):
                    ids.add(key(label,i,view,j))
    require(len(used)==720 and len(ids)==read("manifest.json")["n"]==2700,"counts")
    for m in MODELS:
        info=read("tokens/"+m+".json")
        z=info["signatures"]
        require(ids==set(z) and len({x[1]for x in z.values()})==2700 and info["style"]==chosen(m),"chat keys")
        for s in selected:
            for case,i,x,views in rows(s):
                for view in views:
                    a,b=[z[key(case,i,view,j)] for j in (0,1)]
                    require(a[0]==b[0] and a[2]==b[2] and 0<a[0]<850,"matched token bag")
                    if i==0 and len(views)>1:
                        require(a[2]==z[key(case,1,view,0)][2],"matching across inputs")
    print("30 owners, 120 matched blocks, 720 disjoint inputs and 2,700 prompts per model verified.")
    return p,t


def forecasts():
    check("forecasts")
    for m in MODELS:
        z=read("raw/"+m+".json")
        tok=read("tokens/"+m+".json")
        require(z["model"]==m and z["study"]==check("protocol")and z["tokens"]==tok["inputs"],"model archive")
        require(set(z["answers"])==set(tok["signatures"])and z["digits"]==tok["digits"],"coverage")
        for text,ids,scores,norm in z["answers"].values():
            require(type(text)is str and 0<len(ids)<=8 and all(type(i)is int and i>=0 for i in ids),"answers")
            require(len(scores)==10 and math.isfinite(norm)and all(math.isfinite(x)for x in scores),"logits")
            require(sum(math.exp(x-norm)for x in scores)<=1.0001,"mass")
            if ids[0]in z["digits"]:
                require(scores[z["digits"].index(ids[0])]==max(scores),"rank")
        print(m,"complete raw runs and finite probabilities")


def integer(rec):
    first=(rec[0].strip().splitlines()or [""])[0].strip()
    return int(first.rstrip(".")) if re.fullmatch("[+-]?[0-9]{1,6}[.]?",first) else None


def distribution(row):
    digits=[math.exp(x-row[3])for x in row[2]]
    return digits+[max(0,1-math.fsum(digits))]


def precision(xs,ys):
    # Each case receives its own probability of surviving the cutoff.
    acc=F(0)
    for x,y in zip(xs,ys):
        better=sum(v>x for v in xs)
        acc+=y*min(1,max(0,F(4-better,xs.count(x))))
    return acc


def tail(xs):
    denom=lcm(*(F(x).denominator for x in xs))
    dist=[0]
    for v in xs:
        x=int(v*denom)
        dist=[z+x for z in dist]+[z-x for z in dist]
    return sum(abs(v)>=abs(int(sum(xs)*denom))for v in dist)/len(dist)


def independent(p,t,m,out):
    raw=read("raw/"+m+".json")["answers"]
    for g in "AB":
        effects=[]
        diffs=[]
        for s in p["selected"]:
            if s["cohort"]!=g:
                continue
            e=0
            for b in s["blocks"]:
                v=b["live"]
                a,c=[integer(raw[key(b["id"],v,"full",j)])for j in (0,1)]
                y=t[key(b["id"],v,"full",0)]
                e+=(a==y["before"])-(a==y["after"])+(c==y["after"])-(c==y["before"])
            effects.append(e)
            shift_scores,probe_scores,changed=[],[],[]
            for i in range(16):
                u,v=(key(s["tag"],i,"full",j)for j in (0,1))
                aa,bb=distribution(raw[u]),distribution(raw[v])
                shift_scores.append(round(math.fsum(abs(a-b)for a,b in zip(aa,bb))*.5,9))
                probe_scores.append(t[u]["trace"][1])
                changed.append(int(t[u]["before"]!=t[u]["after"]))
            diffs.append(precision(shift_scores,changed)-precision(probe_scores,changed))
            got=out["groups"][g]["owners"][s["unit"]]
            require(got["gain"]==effects[-1] and F(got["vs_local"])==diffs[-1],"independent owner effects")
        for name,xs in (("code",effects),("utility",diffs)):
            require(out["groups"][g][name]["tail"]==tail(xs),"exact signs")
    print(m,"owner contrasts, cutoff ties and both sign tails agree")


if __name__=="__main__":
    p,t=design()
    if "--design" not in sys.argv:
        forecasts()
        if "--forecasts" not in sys.argv:
            check("release")
            from summary import calculate
            results=read("results.json")
            require(calculate()==results,"statistics drift")
            for m in MODELS:
                independent(p,t,m,results[m])
