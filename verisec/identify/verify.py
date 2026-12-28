"""CPU-only verification from immutable artifacts. --sources also reconstructs prompts."""
from collections import Counter
from itertools import combinations
from math import isfinite
import argparse
import re

import measurement
import calibration
import audit
import sensitivity
from archive import CASES, collect
from common import read, require, check, sha, Path
from theory import RULES, candidates, certificate, holds
from tasks import MODELS, VIEWS, reader_tasks, rank_tasks
from tracker import instant, REPORTS
import variants


def cohorts():
    def norm(s):
        return sha(re.sub("[^a-z0-9]", "", s.lower().split("/")[-1]))
    used = set(read("../excluded.json") + read("../intent/pool.json")["prior"]
               + read("../acquire/screen.json")["previous_candidates"])
    for pool in (read("../origins.json")["projects"],read("../intent/projects.json"),
                 read("../contracts/projects.json"),read("../acquire/projects.json")):
        for key, p in pool.items():
            used.update(map(norm,[key,p.get("repo") or p.get("project") or key]))
    frame = read("frame.json")["projects"]
    owners = {}
    for k,p in CASES.items():
        require(norm(k)==norm(p["repo"]) and norm(k) not in used,k)
        owner=p["repo"].split("/")[0].lower()
        require(frame[p["repo"]]==p["split"]==owners.setdefault(owner,p["split"]),owner)
    require(len(CASES)==13 and len(owners)==8,"split")


def evidence():
    require(RULES==read("theory.json"),"rules")
    records, inventory = read("catalog.json"),read("inventory.json")
    shortlist=read("shortlist.json")
    require(set(CASES)==set(records)==set(inventory)==set(RULES)==set(shortlist),"cohort")
    for k,p in records.items():
        require(len(set(shortlist[k]))==len(shortlist[k])==12 and set(shortlist[k])<=p.keys(),k)
        for i,r in p.items():
            require(min(r["lines"])>=1 and max(r["lines"])<=inventory[k][r["path"]]["lines"],i)
        require(set(candidates(k))<=p.keys(),k)
    # Independent exhaustive check. Other records cannot occur in a minimal set
    # because no registered predicate refers to them.
    for k, pair in read("pairs.json").items():
        for tier in ("tests","explicit","extended"):
            rule=RULES[k]
            active=(tier=="extended" or tier=="explicit" and rule["tier"]!="inferred")
            def left(ids):
                on=active and all(any(i in ids for i in group) for group in rule["needs"])
                return [j for j,v in enumerate(pair) if not on or holds(k,v)]
            ids=candidates(k)
            unique=[list(s) for n in range(len(ids)+1) for s in combinations(ids,n) if len(left(s))==1]
            size=len(unique[0]) if unique else None
            require(certificate(k,pair,tier)==dict(survivors=left(ids),minimum=size,
                    witnesses=[s for s in unique if len(s)==size]),k+" "+tier)
            rule, _=calibration.contract(k,pair)
            require(sum(calibration.holds(rule,x) for x in pair)==1,k)


def models():
    require(sha(calibration.tasks())==read("intervention.json")["digest"],"calibration tasks")
    expected={
        "rank":("protocol",2,2,{f"{k}/rank/{i}" for k in CASES for i in range(12)}),
        "read":("reader",6,4,{k+"/"+v for k in read("pairs.json") for v in VIEWS}),
        "calibration":("calibration",6,4,set(calibration.tasks())),
        "transfer":("variant_model",6,3,{f"{k}/{v}/{i}" for k in REPORTS for v in ("issue","none") for i in range(5)})}
    for stage,(name,n,width,keys) in expected.items():
        digest=check(name+".lock.json")
        for m in MODELS:
            raw=read(f"raw/{m}-{stage}.json")
            require(raw["model"]==m and raw["protocol"]==digest and raw["records"].keys()==keys,m+stage)
            pos=Counter()
            for key,t in raw["records"].items():
                require(len(t["scores"])==n and len(t["ids"])==64 and
                        all(len(a)==width and all(map(isfinite,a)) for a in t["scores"]),key)
                b=t["batch"]
                require(raw["batches"][b]["view"]==key.split("/")[1]+"-"+str(n),key)
                pos[b]+=n
            require(dict(enumerate(r["positions"] for r in raw["batches"]))==pos,m+stage)


def validate():
    for name in ("release","protocol","execution","reader","predictions","calibration","blind",
                 "labels","measurement","variants","variant_model"):
        check(name+".lock.json")
    cohorts()
    evidence()
    models()
    for k,project in read("tracker.json").items():
        for row in project["records"].values():
            require(instant(row["created"])<project["cutoff"],k)
            require(row["eligible"]==(not row["edited"] or instant(row["edited"])<project["cutoff"]),k)
    for path,output in zip(("results","controls","audit","sensitivity"),
                           (*measurement.compute(),audit.audit(),sensitivity.compute()),strict=True):
        require(sha(output)==sha(read(path+".json")),path+" drift")
    print("Verified 13 projects, 12 raw logs, all minima, primary, controls, transfer and hue audit.")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--sources", type=Path)
    p.add_argument("--issues", action="store_true")
    args=p.parse_args()
    validate()
    if args.sources:
        collect(args.sources,False)
        require(sha(rank_tasks(args.sources))==read("render.json")["rank"],"rank")
        for model in MODELS:
            require(sha(reader_tasks(args.sources,model))==read("reader.json")[model],model)
        print("Primary render commitments match.")
    if args.issues:
        require(args.sources and sha(variants.tasks(args.sources))==read("variant_prompts.json")["digest"],"transfer")
        print("Transfer render commitment matches.")
