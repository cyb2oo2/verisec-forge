"""Offline verification of source selection, evidence, readouts and declared units."""
from score import *


def design():
    frame = read("frame.json")
    returns = read("returns.json")
    catalog = read("catalog.json")
    sys.path.insert(0,str(SEEK))
    from utils import forbidden, norm
    from followup import validate
    validate(read("seek-followup.json"))
    pool = frame["candidates"]
    tips = dict(frame["primary"],**frame["extra"])
    seen = read("../seek/screen.json")
    old = set(map(owner,[*seen["primary"],*seen["extra"]]))
    excluded = forbidden()
    for s,field in (("sources.txt","primary"),("supplement.txt","extra")):
        names = (ROOT/s).read_text().split()
        require(set(frame[field])=={r for r in names if owner(r) not in old and norm(r) not in excluded},"recruitment")
    require(set(returns)==set(pool) and len(tips)==320,"frame")
    for k,v in pool.items():
        require(k==sha(v)[:12] and v["rev"]==tips[v["repo"]],"source")
    require(len(PANEL)==252 and sha(PANEL)==frame["panel"],"domain")
    require(frame["pairs"]==pairing(pool,returns),"matching")
    units = [k for p in frame["pairs"] for k in p["units"]]
    require(len(set(pool[k]["fingerprint"] for k in units))==len(units)==len(set(owner(pool[k]["repo"]) for k in units)), "owner or clone")
    require(set(units)==set(catalog["heuristic"])==set(catalog["edges"]),"features")
    for p in frame["pairs"]:
        a,b=p["units"]
        for j in p["queries"]:
            require(returns[a][j]!=returns[b][j],"same answer")
    qs, truth = questions()
    require(truth==catalog["truth"] and catalog["keys"]==[q["id"] for q in qs],"catalog")
    require(len(set(c for row in catalog["prompts"].values() for c in row))==len(qs)*len(MAPS),"prompt repeats")
    for q in qs:
        k = q["id"]
        if q["task"]!="go" or q["unit"]=="hidden":
            require(catalog["prompts"][k]==[sha(render(q,m)) for m in MAPS],"prompt mismatch")
        if q["task"]=="lists":
            answers = set()
            for w in range(5):
                xs = [v if v is not None else w for v in q["proposal"]]
                good = xs==sorted(q["x"])
                answers.add(good)
                if truth[k]=="N":
                    errors = (xs!=sorted(xs),sorted(xs)!=sorted(q["x"]))
                    require(errors=={"order":(True,False),"counts":(False,True),"both":(True,True)}[q["kind"]], "negative kind")
            require(answers=={"Y":{True},"N":{False},"?":{False,True}}[truth[k]],"list proof")
        if q["task"]=="literal":
            require(q["word"]==NAMES[LETTERS.index(truth[k])],"literal")
    for b in blocksets(qs).values():
        require(sorted(truth[k] for k in b)==sorted(LETTERS),"truth balance")
    go = [q for q in qs if q["task"]=="go"]
    perfect = swapping(go,truth,truth)
    require(perfect["matched"]==perfect["n"] and perfect["swapped"]==0,"power control")
    for a,r in static(go,truth).items():
        if a in ("constant","mid","first"):
            require(r["matched"]==r["swapped"] and r["changed"]==0,"no-source baseline")
    print(len(tips),"repositories,",len(pool),"candidate functions,",len(units),"independent owners,",len(qs),"judgments")
    return qs


def logs(model, qs):
    log = read("raw/"+model+".json")
    alphabet = log["alphabet"]
    require(log["model"]==model and log["protocol"]==check("protocol"), "model binding")
    require(set(log["rows"])==set(log["free"])==set(log["inputs"])==set(q["id"] for q in qs), "missing predictions")
    size = len(MAPS)
    for key,sep in SEPS.items():
        merged = key=="space" or (key=="slash" and model!="DS")
        for letter,z in alphabet["joined"][key].items():
            require(len(z)==1 if merged else z==[alphabet["codes"][sep],alphabet["codes"][letter]], "token path")
    seen, counts = set(), Counter()
    for k,rows in log["rows"].items():
        require(len(rows)==len(log["inputs"][k])==size and 0<log["free"][k][1]<=12,"outputs")
        for j,row in enumerate(rows):
            n,digest = log["inputs"][k][j]
            require(digest not in seen and 0<n<960, "ids")
            seen.add(digest)
            require(set(row)==set(SEPS),"separators")
            for key,q in row.items():
                merged = len(alphabet["joined"][key]["Y"])==1
                require(len(q)==2+merged and len(q[1])==3 and (not merged or len(q[2])==3),"candidate coverage")
                require(all(math.isfinite(v) and v<=0 for v in [q[0],*q[1],*(q[2] if merged else [])]),"log p")
                # Compute the maximum directly from final token probabilities. Common prefix terms cancel.
                for native in (True,False):
                    values = q[2] if merged and native else q[1]
                    label, tied, _ = choice(q,alphabet,j,key,native)
                    require(values[LETTERS.index(label)]==max(values),"maximum")
                    require(tied==(values.count(max(values))>1),"tie")
                counts[key]+=1
    require(set(counts.values())=={len(qs)*size},"coverage")
    info = budget(log)
    require(info["forced"]["passes"]==len(qs)*size*3 and info["free"]["passes"]==len(qs),"budget")
    print(model,info["forced"]["passes"],"forced records,",len(log["free"]),"free reports")


if __name__=="__main__":
    check("protocol")
    qs = design()
    if "--design" not in sys.argv:
        check("forecasts")
        for model in MODELS:
            logs(model,qs)
        if "--forecasts" not in sys.argv:
            from recheck import audit
            check("release")
            require(read("results.json")==compute(),"analysis drift")
            require(read("numerics.json")=={m:audit(m) for m in MODELS},"unbatched audit")
            print("Results, identity controls and paired reassignment checks passed.")
