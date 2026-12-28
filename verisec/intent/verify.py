"""Standard-library only. Replay counting and source identities, not GPU inference."""
from collections import Counter
from statistics import median
import re
from common import ROOT, check, read, sha, require
from evidence import CASES, split, VIEWS
from replay import schedule, AUX_HASH
from history import ARCHIVES
from clock_check import summarize
from score import evaluate, MODELS
from diagnostics import metrics


def cohort():
    pool = read("pool.json")
    prior=set(pool["prior"]) | set(read("../excluded.json")) | set(read("../acquire/screen.json")["previous_candidates"])
    prior.update(sha(row["normalized"]) for row in read("../origins.json")["projects"].values())
    def alias(s):
        return sha(re.sub("[^a-z0-9]","",s.lower()))
    for study in ("acquire","contracts"):
        for k,p in read("../"+study+"/projects.json").items():
            prior.update(alias(t) for t in (k,p["distribution"],(p["project"] or k).split("/")[-1]))
    selected={(p["id"],p["target"]) for p in pool["reviewed_interfaces"] if p["sample"]}
    require(selected=={(p["id"],p["target"]) for p in CASES.values()}, "screen")
    require(len(split()["main"])==18 and len(split()["confirmation"])==9, "split")
    observed=Counter()
    for k,p in CASES.items():
        aliases={alias(k),alias(p["repo"].split("/")[-1])}
        require(not aliases & prior, "overlap "+k)
        prior |= aliases
        require(p["files"][p["path"]]==read("revisions.json")[k]["before"], k)
        for tag,a in p["evidence"].items():
            require(0<a["lines"][0]<=a["lines"][1] and a["path"] in p["files"], k)
            observed[tag]+=1
    require(observed==dict(D=25,M=4,T=21,C=20),"spans")
    require(sum(map(len,read("anchors.json").values()))==67,"anchors")


def proposals():
    require(sha(read("helpers.json"))==AUX_HASH and sha(read("history_sources.json"))==ARCHIVES,"sources")
    blind=(ROOT/"BLIND.md").read_text(encoding="utf-8")
    for name in ("probe.lock.json","raw/probe.json","probe_support.json"):
        require(name+"  "+sha((ROOT/name).read_bytes()) in blind, name)
    for m in MODELS:
        data=read("raw/"+m+".json")
        require(data["protocol"]==check("protocol.lock.json") and data["model"]==m,m)
        require(len(data["rows"])==81 and {r["case"]+"/"+r["view"]:r["prompt"] for r in data["rows"]}==read("prompts.json"),m)
        require(all(data["batches"][r["batch"]]["view"]==r["view"] and 0<r["tokens_out"]<=140
                    and 0<r["tokens_in"]<=1560 for r in data["rows"]),m)
    z=read("raw/probe.json")
    require(z["lock"]==check("probe.lock.json") and len(z["rows"])==70, "probe")
    require({r["case"]+"/"+r["source"]:r["prompt"] for r in z["rows"]}==read("probe_prompts.json"),"probe prompts")
    require(set(read("probe_support.json"))==set(read("probe_prompts.json")),"probe audit")


def evidence():
    observed=read("observations.json")
    witnesses=read("witnesses.json")
    anchors=read("anchors.json")
    cases=read("adjudication.json")
    for k,bank in read("novel.json").items():
        require(len(set(map(sha,bank)))==6 and not set(map(sha,bank)) & {sha(a) for a,r in anchors.get(k,[])},k)
    require(set(observed)==set(cases)==set(CASES)==set(read("novel.json")),"project coverage")
    for k,rows in observed.items():
        require(sha(list(schedule(k)))==sha([(c["suite"],c["args"]) for c in rows]),k)
        for row in rows:
            a,b=row["before"],row["after"]
            require(all(v["ns"]>=0 and v["normal"]==("value" in v) for v in (a,b)), k)
            if row["suite"]=="history":
                w,=witnesses[k]
                require(b["normal"] and sha(b["value"])==sha(w["expected"]), k)
                require(not a["normal"] or sha(a["value"])!=sha(w["expected"]), k)
                if cases[k]["kind"]=="repair":
                    require(a["normal"] and w["archive_match"], k)
    positive={k for k,p in cases.items() if p["kind"]=="repair"}
    reports=read("history.json")
    require(set(reports)==positive,"test replay")
    for k,t in reports.items():
        require(t["before"]["regression"]=="fail" and t["after"]["regression"]=="pass",k)
        require(t["before"]["prior"].keys()==t["after"]["prior"].keys() and
                all(x=="pass" for x in t["before"]["prior"].values()),k)
    require(sum(s!="pass" for t in reports.values() for s in t["after"]["prior"].values())==1,"side effect")
    cost=read("cost.json")
    require(cost["rows"]==sum(v[side]["normal"] for rows in observed.values() for v in rows for side in ("before","after")), "host rows")
    require(all(median(x["ns"])==x["median_ns"] for x in [cost["gate"],*cost["checks"].values()]), "host medians")


def verify():
    for name in ("protocol","predictions","blind","probe","judgments","release"):
        check(name+".lock.json")
    cohort()
    proposals()
    evidence()
    results=evaluate()
    require(sha(results)==sha(read("results.json")),"paired results")
    diag=metrics()
    require(sha(diag)==sha(read("diagnostics.json")),"diagnostics")
    all_cases=results["groups"]["all"]
    require(len(all_cases["eligible"])==2 and not all_cases["model_only"], "primary endpoint")
    require(diag["differences"]==0 and diag["probe"]["paired"]==["reana-client/T"] and not diag["probe"]["clean"],"secondary")
    require(sum(v[3]=="alarm" for v in summarize())==3, "threshold probe")
    print("OK | 27 projects, 70 spans, 243 primary and 70 supplementary completions, 162 paired calls")
    print("2 direct ordinary returns, no supported model-only detection. Recomputed decisions from recorded calls.")


if __name__=="__main__":
    verify()
