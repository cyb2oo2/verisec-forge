"""Aggregate primary effects and secondary operational comparisons from sealed logs."""
from endpoints import *
from lexical import fit
import random


def bootstrap(values):
    rng=random.Random(99173)
    n=len(values)
    means=sorted(math.fsum(rng.choices(values,k=n))/n for _ in range(10000))
    return [round(means[249],6),round(means[9749],6)]


def confusion(arr):
    d=Counter()
    for a in arr:
        d["tp" if a["changed"] and a["alert"]else "fn" if a["changed"] else "fp" if a["alert"] else "tn"]+=1
        d["invalid"]+=a["invalid"]
        d["exact"]+=a["exact"]
    return {k:d[k]for k in ("tp","fn","fp","tn","invalid","exact")}


def secondary(p,stuff,t,baselines,data):
    owners={}
    for s in p["selected"]:
        k=s["unit"]
        family=p["roster"][k]["family"]
        z,items=stuff[k]
        augmented={}
        # Matched input-only and lexical answer predictors.
        for method,pred in baselines.items():
            cnt=Counter()
            for b in s["blocks"]:
                vals=[pred[key(b["id"],i,"full",0)]for i in (b["live"],1-b["live"])]
                local={}
                for i in range(2):
                    for j in range(2):
                        row=pred[key(b["id"],i,"full",0)]
                        local[key(b["id"],i,"full",j)]=[str(row["pred"][j]),[],[0]*10,3.]
                d=block(local,b,"full")
                a,bv=[v["risk"] for v in vals]
                d["pick2"]=2*int(a>bv)+int(a==bv)
                cnt.update(d)
            augmented[method]=dict(cnt)
            for a in items:
                a[method]=pred[a["id"]]["risk"]
        scores={}
        targets=[r["changed"] for r in items]
        for method in ("random","input","static","coverage","local","magnitude","alert","shift"):
            xs=[r[method]for r in items]
            scores[method]=[float(credit(xs,targets,k))for k in (1,2,4,8,16)]
        alias=Counter()
        pairs=Counter()
        for b in s["blocks"]:
            y=[b["base"],b["base"]]
            y[b["live"]]=b["change"]
            for i in range(2):
                for j in range(2):
                    truth=b["base"] if j==0 else y[i]
                    a,c=[parse(data[key(b["id"],i,v,j)][0])for v in ("full","anon")]
                    alias["flip"]+=int(a is not None and c is not None and a!=c)
                    alias["loss"]+=int(a==truth and c!=truth)
                    alias["win"]+=int(a!=truth and c==truth)
                    alias["both"]+=int(a==c==truth)
                arr=t[key(b["id"],i,"full",0)]
                other=t[key(b["id"],1-i,"full",0)]
                if i==b["live"]:
                    for name,idx in (("local",1),("coverage",0),("magnitude",2)):
                        a,c=arr["trace"][idx],other["trace"][idx]
                        pairs[name]+=2*int(a>c)+int(a==c)
        owners[k]=dict(cohort=s["cohort"],family=family,matched={**z,**augmented},alias=dict(alias),
                       pairs=dict(pairs),budget=scores,pool=confusion(items))
    report={}
    for group in ("A","B","AB"):
        subset=[v for v in owners.values() if v["cohort"]in group]
        sums={}
        for a in ("alias","pool","pairs"):
            c=Counter()
            for r in subset:
                c.update(r[a])
            sums[a]=dict(c)
        matched={}
        for v in subset[0]["matched"]:
            c=Counter()
            for r in subset:
                c.update(r["matched"][v])
            matched[v]=dict(c)
        budget={}
        for method in subset[0]["budget"]:
            budget[method]=[math.fsum(x)for x in zip(*(r["budget"][method]for r in subset))]
        by_owner=[[r["matched"]["full"]["gain"]/8,
                   (r["budget"]["shift"][2]-r["budget"]["local"][2])/4,
                   (r["budget"]["shift"][2]-r["budget"]["random"][2])/4,
                   r["budget"]["shift"][2]/4,r["budget"]["local"][2]/4,
                   r["matched"]["full"]["complete"]/4]for r in subset]
        labels=("gain","local_delta","random_delta","shift","local","complete")
        intervals={name:bootstrap(v)for name,v in zip(labels,zip(*by_owner))}
        families={}
        for f in sorted({r["family"]for r in subset}):
            ix=[j for j,r in enumerate(subset)if r["family"]==f]
            def mean(indices,j):
                return math.fsum(by_owner[i][j]for i in indices)/len(indices)
            other=[i for i in range(len(subset))if i not in ix]
            families[f]=dict(n=len(ix),within=[mean(ix,j)for j in range(6)],leave=[mean(other,j)for j in range(6)])
        report[group]=dict(**sums,matched=matched,budget=budget,ci=intervals,families=families)
    return dict(owners=owners,groups=report)


def calculate():
    check("protocol")
    check("forecasts")
    p,t=read("panel.json"),read("truth.json")
    baselines=fit(p,t,read("features.json"))
    out={}
    for m in MODELS:
        log=read("raw/"+m+".json")
        data=log["answers"]
        z,stuff=endpoints(m,data,p,t)
        z["extra"]=secondary(p,stuff,t,baselines,data)
        z["timing"]={k:v for k,v in log.items()if k!="answers"}
        z["generated"]=sum(len(r[1])for r in data.values())
        z["strict"]=sum(parse(r[0],True)is not None for r in data.values())
        out[m]=z
    return out


if __name__=="__main__":
    results=calculate()
    if "--check"in sys.argv:
        require(read("results.json")==results,"drift")
    else:
        save("results.json",results)
    for m,z in results.items():
        print(m,z["calibration"]["test"],z["replication"])
        for g in ("A","B","AB"):
            s=z["groups"][g]
            print(g,s["code"],s["utility"],s["top"])
