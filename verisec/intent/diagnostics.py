"""Secondary measures. Never provide a patched value to a predictor before its contract is sealed."""
from collections import Counter
from common import read, save, sha, require
from evidence import CASES,VIEWS,visible
from predicate import check_contract,parse
from probe import extract
from score import MODELS,POLICIES,combine,hypotheses
from transfer import report as transfer


def cost(raw):
    return dict(calls=len(raw),tokens_in=sum(x["tokens_in"] for x in raw),tokens_out=sum(x["tokens_out"] for x in raw))


def diagnostic():
    raw = read("raw/probe.json")
    audit = read("probe_support.json")
    bykey = {x["case"]+"/"+x["source"]:extract(x["source"],x["text"]) for x in raw["rows"]}
    base = read("results.json")
    obs = read("observations.json")
    gold = base["groups"]["all"]["eligible"]
    details, paired, clean, proof = {},[],[],[]
    tallies=Counter()
    for k,p in CASES.items():
        rules = {}
        for tag in p["evidence"]:
            name=k+"/"+tag
            rule=bykey[name]
            supported=audit[name]["support"]=="yes"
            pairs = [(check_contract(rule,r["args"],r["before"]["value"]) if r["before"]["normal"] else "exception",
                      check_contract(rule,r["args"],r["after"]["value"]) if r["after"]["normal"] else "exception")
                     for r in obs[k]]
            stable=[a for (a,b),d in zip(pairs,base["decisions"][k],strict=True) if d["stable"] and d["suite"]=="novel"]
            rules[tag]=dict(rule=rule, votes=pairs, support=supported)
            if k in gold and pairs[0]==("alarm","pass"):
                paired.append(name)
                if stable and "alarm" not in stable:
                    clean.append(name)
                    if supported:
                        proof.append(name)
        for i,d in enumerate(base["decisions"][k]):
            prefix="fixed" if d["suite"]=="history" else ("stable" if d["stable"] else "")
            if prefix:
                j=int(prefix=="fixed")
                vote=combine(*(z["votes"][i][j] for z in rules.values()))
                tallies[prefix]+=1
                tallies[prefix+"_covered"]+=vote in ("pass","alarm")
                tallies[prefix+"_alarm"]+=vote=="alarm"
        details[k]=rules
    return dict(status=dict(Counter(a["status"] for a in bykey.values())), grounded=[n for n,a in audit.items() if a["support"]=="yes"],
                controls=dict(tallies), paired=paired,clean=clean,proof=proof,details=details,
                cost=dict(**cost(raw["rows"]),seconds=round(sum(raw["seconds"]),5),load=round(raw["load_s"],5)))


def metrics():
    out = read("results.json")
    primary=out["groups"]["all"]
    obs=read("observations.json")
    cases=read("adjudication.json")
    raw={}
    for m in MODELS:
        log=read("raw/"+m+".json")
        views={}
        for v in VIEWS:
            subset=[x for x in log["rows"] if x["view"]==v]
            parsed=[parse(x["text"],visible(x["case"],v))["status"] for x in subset]
            views[v]=dict(**cost(subset),status=dict(Counter(parsed)),
                          seconds=round(sum(q["seconds"] for q in log["batches"] if q["view"]==v),5))
        raw[m]=dict(views=views,load=round(log["load_s"],5),memory=log["peak_memory_bytes"])
    rows=[(k,r,d) for k,l in obs.items() for r,d in zip(l,out["decisions"][k],strict=True)]
    fresh=[(k,r,d) for k,r,d in rows if d["suite"]=="novel"]
    hist=[(k,r,d) for k,r,d in rows if d["suite"]=="history"]
    wide=[k for k,r,d in hist if r["before"]["normal"]]
    methods={}
    for m in POLICIES:
        def stats(triples):
            votes=Counter(d["old"][m] for k,r,d in triples)
            return dict(n=sum(votes.values()),covered=votes["alarm"]+votes["pass"],alarm=votes["alarm"],states=dict(votes))
        wide_hits=[k for k,r,d in hist if k in wide and d["old"][m]=="alarm" and d["new"][m]=="pass"]
        fixed=[d["new"][m] for k,r,d in hist if k in primary["eligible"]]
        methods[m]=dict(wide=wide_hits,eligible_fixed_alarms=fixed.count("alarm"),
            eligible_fixed_covered=sum(a in ("alarm","pass") for a in fixed),
            positives=stats([(k,r,d) for k,r,d in hist if k in primary["eligible"]]),
            stable=stats([(k,r,d) for k,r,d in fresh if d["stable"]]),
            changed=stats([(k,r,d) for k,r,d in fresh if not d["stable"] and r["before"]["normal"]]))
    return dict(models=raw,probe=diagnostic(),policies=methods,transfer=transfer(),wide=wide,
        historical=len(hist),novel=len(fresh),changed=[k for k,r,d in fresh if not d["stable"] and r["before"]["normal"]],
        exceptions=[k for k,r,d in fresh if not r["before"]["normal"] or not r["after"]["normal"]],
        gates=[k for k,h in hypotheses().items() if h["gate"]],
        differences=sum(d[v]["static"]!=d[v]["hybrid"] for k,r,d in rows for v in ("old","new")),
        ns=sum(r[v]["ns"] for k,r,d in rows for v in ("before","after")),
        supported={m:[k for k,p in read("support.json").items() if p[m]["support"]=="yes"] for m in MODELS})


if __name__ == "__main__":
    save("diagnostics.json",metrics())
