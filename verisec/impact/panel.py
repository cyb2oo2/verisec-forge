"""Resolve execution labels separately from unlabeled inference packets."""
import sys
from pathlib import Path
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from cohort import *
from changes import swap
from allocate import allocate
from build import versions
from reader import controls,MODELS,resources,prepare,chosen
from screening import domain,labels,rule,trials,run,bounded
from impact_probe import instrument
from worker import load_function
from time import perf_counter
import statistics

VIEWS=("full","anon","shuffle","blind")
HIDDEN="def evaluate(items):\n    # Body hidden. Give your best integer guess from the input."


def key(case,i,v,j):
    return sha(["forecast",case,i,v,j if v!="blind" else 0])[:16]


def inputs(selected,r):
    used={tuple(x)for s in selected for b in s["blocks"] for x in b["inputs"]}
    for s in selected:
        xs=domain(r[s["unit"]]["family"])
        free=sorted((x for x in xs if x not in used),key=lambda x:sha(["impact-budget-v1",s["unit"],x]))[:16]
        require(len(free)==16,"pool")
        used.update(free)
        s["pool"]=[list(x)for x in free]


def rows(s):
    for b in s["blocks"]:
        for i,x in enumerate(b["inputs"]):
            yield b["id"],i,x,VIEWS
    for i,x in enumerate(s["pool"]):
        yield s["tag"],i,x,("full",)


def data(panel,units):
    calls={k:v[:2] for k,v in controls("test").items()}
    for s in panel["selected"]:
        k=s["unit"]
        src=units[k]["code"]
        r=panel["roster"][k]
        a=r["attempts"][s["idx"]]
        alt=swap(src,a["edit"])
        require(sha(src)==r["view"] and sha(alt)==a["code"],"body hash")
        versions_by_name=versions(src,alt,s["format"])
        versions_by_name["blind"]=[HIDDEN]
        for label,i,x,views in rows(s):
            for v in views:
                for j,body in enumerate(versions_by_name[v]):
                    uid=key(label,i,v,j)
                    require(uid not in calls,"ID collision")
                    calls[uid]=[body,x]
    require(len({sha(v)for v in calls.values()})==len(calls),"duplicate prompts")
    return calls


def timed(fn,xs):
    for x in xs:
        fn(list(x))
    values=[]
    for _ in range(7):
        start=perf_counter()
        for __ in range(250):
            for x in xs:
                fn(list(x))
        values.append((perf_counter()-start)*1e6/(250*len(xs)))
    return values


def execute(p,units,benchmark=False):
    out={}
    times={}
    count=0
    for s in p["selected"]:
        k=s["unit"]
        u=units[k]
        src=u["code"]
        r=p["roster"][k]
        a=r["attempts"][s["idx"]]
        alt=swap(src,a["edit"])
        family=r["family"]
        require(rule(u)==family,"old reference")
        before=labels(family)
        after=trials(alt,family)
        count+=len(after)*3
        require(sha(list(after.values()))==a["out"],"new vector")
        bodies=versions(src,alt,s["format"])
        functions={v:[load_function(x)[0]for x in bodies[v]]for v in ("full","anon")}
        probe=instrument(src,alt)
        for label,i,x,views in rows(s):
            y=before[tuple(x)]
            z=after[tuple(x)]
            for v in ("full","anon"):
                require([run(fn,x)[0]for fn in functions[v]]==[y,z],"alias invariance")
            old,trace=bounded(lambda:probe(x))
            require(old==y,"probe transparency")
            out[key(label,i,"full",0)]=dict(before=y,after=z,trace=trace)
        if benchmark:
            times[k]=dict(old=timed(functions["full"][0],s["pool"]),new=timed(functions["full"][1],s["pool"]),
                          probe=timed(probe,s["pool"]))
    print(count,"domain evaluations and",len(out)*4,"full or renamed calls plus",len(out),"old probes",flush=True)
    return out,times


def signatures(m,p,calls):
    res=resources(m)
    style=chosen(m)
    ids={k:prepare(m,res,*v,style)for k,v in calls.items()}
    require(len(ids)==len({tuple(t)for t in ids.values()}),"unique tokenizations")
    def same(x,y,changed):
        require(Counter(x)==Counter(y),"token bag")
        if changed:
            require(sum(a!=b for a,b in zip(x,y))==2,"two positions")
    for s in p["selected"]:
        for case,i,x,views in rows(s):
            for v in views:
                pair=[ids[key(case,i,v,j)] for j in range(2)]
                if v!="blind":
                    same(*pair,True)
                if len(views)>1 and i==0:
                    for j in range(2):
                        same(pair[j],ids[key(case,1,v,j)],False)
    sig={k:[len(row),sha(row),sha(sorted(row))] for k,row in ids.items()}
    print(m,style,len(ids),sum(map(len,ids.values())),max(map(len,ids.values())),flush=True)
    return ids,dict(style=style,digits=res[3],inputs=sha(ids),signatures=sig)


def make(d):
    r=read(d/"roster.json")
    c=read(d/"compatible.json")
    pool=read(d/"pool.json")
    selected=allocate(r,c,n=4,goal=20,cap=6)
    inputs(selected,r)
    p=dict(tips=read(d/"tips.json"),roster=r,selected=selected)
    u={s["unit"]:pool[s["unit"]]for s in selected}
    print(len(u),Counter(s["cohort"]for s in selected))
    calls=data(p,u)
    truth,times=execute(p,u,True)
    for name,obj in (("panel",p),("truth",truth),("cpu",times),("manifest",dict(packet=sha(calls),n=len(calls))),
                     ("allocation",c)):
        save(d/(name+".json"),obj)
    save(d/"selected.json",u)
    save(d/"packet.json",calls)


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    if "--tokens" in sys.argv:
        for m in MODELS:
            _,sig=signatures(m,read(d/"panel.json"),read(d/"packet.json"))
            save(d/"tokens"/(m+".json"),sig)
    else:
        make(d)
