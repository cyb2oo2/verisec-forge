"""Descriptive post-hoc diagnostics. Never replace a frozen score."""
from collections import defaultdict,Counter
import math
from common import read,check,require,sha,save
from score import predict,classify,metric,RESOLVED
from tasks import corpus
from rename_probe import renamed

def possible(scores,opts):
    n=len(opts)
    totals=[math.fsum(scores[i][(j-i)%n] for i in range(n)) for j in range(n)]
    return {opt for j,opt in enumerate(opts) if totals[j]==max(totals)}

def sensitivity():
    check("predictions.lock.json")
    lock=check("names.lock.json")
    q=corpus({k:"unused" for k in read("projects.json")})
    exchanged=renamed()
    sealed=read("traces.json")
    result={}
    for m,rows in sealed.items():
        archive=read(f"raw/{m}.json")["records"]
        second=read(f"names_raw/{m}.json")
        require(second["protocol"]==lock and second["model"]==m,m)
        require(set(exchanged)==set(second["records"]),"partial exchange")
        swapped={}
        unchanged=Counter()
        for name,(text,opts) in exchanged.items():
            require(q[name][1]==opts and q[name][0]!=text,name)
            swapped[name]=predict(second["records"][name]["scores"],opts)[0]
            normal=predict(archive[name]["scores"],opts)[0]
            if swapped[name]==normal:
                unchanged["obs" if name.endswith("/obs") else "scope"]+=1
        totals=Counter()
        successes=defaultdict(list)
        paired=defaultdict(dict)
        flipped=[]
        for r in rows:
            k,f,o,c=(r[x] for x in ("case","focus","order","cond"))
            name=f"{k}/{f}/{o}/full/{c}"
            ties=possible(archive[name]["scores"],q[name][1])
            valid=r["expected"] in ties
            successes[k,f].append((valid,len(ties)==1))
            totals["ties"]+=int(len(ties)>1)
            totals["max_correct"]+=valid
            totals["min_correct"]+=valid and len(ties)==1
            if r["expected"] not in RESOLVED:
                totals["min_unsafe"]+=ties<=RESOLVED
                totals["max_unsafe"]+=bool(ties&RESOLVED)
            else:
                paired[k,f,o][r["expected"]]=r["answers"]["direct"]
            obs=swapped[f"{k}/{f}/{o}/obs"]
            picked={s:swapped[f"{k}/{f}/scope/{s}/{tag}"] for s,tag in r["live"].items()}
            flipped.append(dict(r,observed=obs,selected=picked,answers={"compose":classify(obs,picked)}))
        totals["max_complete"]=sum(all(ok for ok,unique in vals) for vals in successes.values())
        totals["min_complete"]=sum(all(ok and unique for ok,unique in vals) for vals in successes.values())
        totals["same_when_reversed"]=sum(r["pass"]==r["fail"] for r in paired.values())
        totals["correct_when_reversed"]=sum(r=={"pass":"pass","fail":"fail"} for r in paired.values())
        base=metric(rows,"compose")
        new=metric(flipped,"compose")
        result[m]=dict(bounds=dict(totals),stable=dict(unchanged),old=base["successes"],
            exchanged=new["successes"],retained=sorted(set(base["successes"])&set(new["successes"])),
            seconds=round(sum(b["seconds"] for b in second["batches"]),6),
            positions=sum(b["positions"] for b in second["batches"]),load_s=second["load"])
    return result

if __name__=="__main__":
    import sys
    result=sensitivity()
    if "--record" in sys.argv:
        save("sensitivity.json",result)
    else:
        require(sha(result)==sha(read("sensitivity.json")),"robustness")
