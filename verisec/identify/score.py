"""Auditable closed-world inference on the frozen two-implementation family."""
from collections import Counter
from itertools import combinations,permutations
from math import comb,factorial
from common import read,save,check,sha,require
from archive import CASES
from tasks import RULES,MODELS,VIEWS,choices,means,placements,owner
from theory import supported,survivors,certificate
from replay import summarize,blinded

TIERS=("tests","explicit","extended")
PATHS=("lex","model","mix","best")


def decision(row):
    scores=row["scores"]
    avg=means(scores)
    i=max(range(3),key=lambda j:avg[j])
    votes=[order[max(range(3),key=lambda j:values[j])] for order,values in zip(placements(range(3)),scores,strict=True)]
    return dict(answer=i,agreement=votes.count(i),margin=round(avg[i]-max(z for j,z in enumerate(avg) if j!=i),5))


def trial(k,values,trace,model,rows):
    target=next(i for i,v in enumerate(values) if sha(v)==sha(trace["after"]["returned"]["value"]))
    pool=read("shortlist.json")[k]
    picks=choices(k,model)
    votes={v:decision(rows[k+"/"+v]) for v in VIEWS}
    picks["mismatch"]=choices(owner(k,"mismatch"),model)["best"]
    result=dict(target=target,views=votes,picks=picks,tiers={})
    for tier in TIERS:
        proof=certificate(k,values,tier)
        left=proof["survivors"]
        status=("underdetermined" if len(left)==2 else "conflict" if not left else
                "identified" if left==[target] else "opposes")
        sufficient={v:(status=="identified" and v not in ("none","mismatch") and
                       survivors(k,values,picks[v],tier)==[target]) for v in VIEWS}
        route={}
        for v in PATHS[:3]:
            ok=votes[v]["answer"]==target
            reference=votes["best"]["answer"]==target
            if status!="identified":
                attr=status
            elif sufficient[v]:
                attr="grounded" if ok else "reader"
            elif reference:
                attr="retrieval_recoverable"
            else:
                attr="joint_unresolved"
            route[v]=attr
        result["tiers"][tier]=dict(**proof,status=status,sufficient=sufficient,route=route,
             shortlist=status=="identified" and supported(k,pool),
             random_pairs=(sum(supported(k,c) for c in combinations(pool,2)) if status=="identified" else 0))
    return result


def group(keys,modeltrials,tier):
    xs={k:x for k,x in modeltrials.items() if k in keys}
    ids=[k for k,x in xs.items() if x["tiers"][tier]["status"]=="identified"]
    missing=[k for k,x in xs.items() if x["tiers"][tier]["status"]=="underdetermined"]
    paths={}
    for v in VIEWS:
        def correct(k):
            return xs[k]["views"][v]["answer"]==xs[k]["target"]
        sufficient=[k for k in ids if xs[k]["tiers"][tier]["sufficient"][v]]
        hits=[k for k in sufficient if correct(k)]
        paths[v]=dict(sufficient=sufficient,grounded=hits,
             raw=[k for k in xs if correct(k)],
             ungrounded_hits=[k for k in xs if correct(k) and k not in hits],
             defer=[k for k in xs if xs[k]["views"][v]["answer"]==2],
             unresolved_defer=[k for k in missing if xs[k]["views"][v]["answer"]==2],
             unanimous=[k for k in xs if xs[k]["views"][v]["agreement"]==6],
             warranted=[k for k in xs if k in hits or (k not in sufficient and xs[k]["views"][v]["answer"]==2)])
    bottleneck={v:dict(Counter(xs[k]["tiers"][tier]["route"][v] for k in ids)) for v in PATHS[:3]}
    delta={}
    for a,b in [("model","lex"),("mix","lex"),("best","none")]:
        h1,h2=set(paths[a]["grounded"]),set(paths[b]["grounded"])
        f1,f2=set(paths[a]["sufficient"]),set(paths[b]["sufficient"])
        delta[a+"-"+b]=dict(added_hits=sorted(h1-h2),lost_hits=sorted(h2-h1),
                             added_support=sorted(f1-f2),lost_support=sorted(f2-f1))
    return dict(n=len(xs),identified=ids,missing=missing,paths=paths,bottleneck=bottleneck,delta=delta,
        shortlist=sum(xs[k]["tiers"][tier]["shortlist"] for k in ids),
        random_expected=round(sum(xs[k]["tiers"][tier]["random_pairs"] for k in ids)/comb(12,2),6),
        switched=[k for k in paths["best"]["grounded"] if k in paths["drop"]["defer"]],
        robust=[k for k in paths["best"]["grounded"] if k in paths["drop"]["defer"]
                and k in paths["none"]["defer"] and k in paths["mismatch"]["defer"]])


def cost(log):
    bs=log["batches"]
    return dict(tokens=sum(b["tokens"] for b in bs),positions=sum(b["positions"] for b in bs),
                seconds=round(sum(b["seconds"] for b in bs),4),load=round(log["load"],4),
                peak_bytes=log["peak_bytes"])


def evaluate():
    trace=read("executions.json")
    pairs=blinded(trace)
    require(pairs==read("pairs.json"),"pair labels")
    eligible={k:summarize(v) for k,v in trace.items()}
    cases=[k for k,d in eligible.items() if d["eligible"]]
    subset={g:[k for k in cases if CASES[k]["split"]==g] for g in ("main","confirmation")}
    subset.update(all=cases,all_differing=list(pairs),
        strict=[k for k in cases if read("adjudication.json")[k]["kind"]=="repair"])
    results={}
    for m in MODELS:
        readlog=read("raw/"+m+"-read.json")
        rank=read("raw/"+m+"-rank.json")
        trials={k:trial(k,v,trace[k],m,readlog["records"]) for k,v in pairs.items()}
        groups={g:{t:group(keys,trials,t) for t in TIERS} for g,keys in subset.items()}
        results[m]=dict(groups=groups,cases=trials,cost=dict(rank=cost(rank),read=cost(readlog)))
    return dict(eligibility=eligible,splits=subset,models=results)


if __name__=="__main__":
    check("labels.lock.json")
    save("results.json",evaluate())
