"""Separate post-score audit on unqueried real examples and preregistered grids."""
from decimal import Decimal
from itertools import product
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

from family import OLD,CLOSED,Panel,receipt,key
from replay import packet,evaluate
from score import records
from utils import sha,read,save,require,ROOT,check

RULES={"from-exponential":"asNumber","trim-trailing-lines":"trim"}


def grid(k):
    if k=="from-exponential":
        for sign,digits,ex in product(("", "-"),("12.125","23.875","12.1234567890123456789","98.76543210987654321"),(-3,-5,-8,-12)):
            x=sign+digits+"e"+str(ex)
            yield [x],format(Decimal(x),"f"),("short" if len(digits)<10 else "long")
    if k=="trim-trailing-lines":
        for l,r,body,e in product((""," ","\t"),(""," ","\t"),("azure","river\nbank"),("","\n","\r","\r\n")):
            y=l+body+r
            yield [y+e],y,("padded" if l+r else "plain")


def run_project(bundle):
    from extract import groups
    k,p,raw,_=bundle
    old,new=(groups(raw[p[side]+":"+p["test"]])[p["fn"]] for side in ("base","change"))
    seen={sha(c["args"]) for c in p["calls"]}
    extras=[dict(**new[h],added=h not in old) for h in sorted(new.keys()-seen)]
    probes=[dict(args=x,y=y,group=g) for x,y,g in grid(k) if sha(x) not in old and sha(x) not in new]
    rows={}
    if extras or probes:
        for side in ("base","change"):
            req=packet(p,raw,side)
            req["calls"]=[r["args"] for r in extras+probes]
            rows[side]=evaluate(req)["rows"]
    return dict(extras=extras,probes=probes,rows=rows)


def replay(folder):
    from panel import restore
    eligible=read("results.json")["groups"]["all"]
    items=[x for x in restore(folder) if x[0] in eligible]
    with ThreadPoolExecutor(4) as pool:
        return dict(zip([x[0] for x in items],pool.map(run_project,items),strict=True))


def analyze(data):
    base=records()
    cases=read("cases.json")
    out={}
    for k,d in data.items():
        p=Panel(k,base)
        extras=d["extras"]
        probes=d["probes"]
        calls=extras+probes
        n=len(p.y)
        require(len({sha(c) for c in p.inputs+[x["args"] for x in calls]})==n+len(calls),k)
        if calls:
            p.inputs.extend([z["args"] for z in calls])
            for side in ("base","change"):
                for o in p.rows[side]:
                    values=d["rows"][side][o]
                    require(len(values)==len(calls),"rows")
                    p.rows[side][o]+=tuple(map(key,values))
            p.old=p.rows["base"]["identity"]
            p.new=p.rows["change"]["identity"]
            p.y+=tuple(receipt(z["y"]) for z in calls)
        rest=range(n,n+len(extras))
        verified=[i for i in rest if p.new[i]==p.y[i]]
        r=out[k]=dict(n=len(extras),verified=len(verified),added=sum(extras[i-n]["added"] for i in verified),
                      rejected=[i-n for i in rest if i not in verified])
        for mode in (CLOSED,OLD):
            hypotheses=p.bank(mode)
            before={j:v for j,v in hypotheses.items() if all(v[i]==p.y[i] for i in p.menu)}
            after={j:v for j,v in before.items() if all(v[i]==p.y[i] for i in verified)}
            def state(u):
                ans={v[1] for v in u.values()}
                if not ans:return "refuted"
                if len(ans)!=1 or None in ans:return "ambiguous"
                return "right" if ans=={p.y[1]} else "wrong"
            require((state(before)=="right")==cases[k]["spaces"][mode]["1"]["full"]["hit"],"alias drift")
            r[mode]=dict(before=state(before),after=state(after),surviving=list(after))
        if k not in RULES:continue
        op=RULES[k]
        require(op in cases[k]["proposal"]["chosen"] and p.rows["base"][op][1]==p.y[1]!=p.old[1],"proposal")
        def compare(ids):
            ids=list(ids)
            candidate=p.rows["base"][op]
            differences=[i for i in ids if candidate[i]!=p.y[i]]
            return dict(n=len(ids),old_errors=sum(p.old[i]!=p.y[i] for i in ids),
                 later_errors=sum(p.new[i]!=p.y[i] for i in ids),policy_errors=len(differences),
                 counterexamples=[i-n for i in differences if p.old[i]==p.new[i]==p.y[i]])
        r["proposal"]=dict(operator=op,extra=compare(verified),grid=compare(range(n+len(extras),n+len(calls))),
          groups={g:compare(n+len(extras)+j for j,z in enumerate(probes) if z["group"]==g)
                  for g in sorted({z["group"] for z in probes})})
    return out


if __name__=="__main__":
    check("holdout")
    data=replay(Path(sys.argv[1]))
    results=analyze(data)
    if "--record" in sys.argv:
        require(not (ROOT/"reserve.json").exists(),"no overwrite")
        save("reserve.json",data,compact=True)
        save("stress.json",results)
    require(sha(data)==sha(read("reserve.json")) and sha(results)==sha(read("stress.json")),"stress drift")
    for k,v in results.items():
        if "proposal" in v:print(k,v["proposal"])
    print(sum(r["n"] for r in results.values()),sum(r["verified"] for r in results.values()))
