from common import ROOT, read, sha, save, check, require
import sys

LOCKS = {
    "protocol": ["PLAN.md","PROTOCOL.md","pool.json","projects.json","prompts.json","anchors.json",
                 "common.py","evidence.py","generate.py","predicate.py","score.py","baselines.py","seal.py",
                 "../models.json","../excluded.json","../origins.json","../contracts/projects.json","../acquire/projects.json"],
    "predictions": ["protocol.lock.json","raw/Q7.json","raw/Q1.json","raw/DS.json"],
    "blind": ["predictions.lock.json","support.json","novel.json","BLIND.md"],
    "judgments": ["blind.lock.json","adjudication.json","observations.json","witnesses.json","replay.py","revisions.json"],
}


def seal(name):
    dest = name + ".lock.json"
    require(not (ROOT / dest).exists(), "no overwrite")
    for f in LOCKS[name]:
        if f.endswith(".lock.json"):
            check(f)
    if name == "predictions":
        for model in ("Q7","Q1","DS"):
            data = read("raw/" + model + ".json")
            require(data["model"] == model and data["protocol"] == check("protocol.lock.json") and
                    {r["case"]+"/"+r["view"]:r["prompt"] for r in data["rows"]} == read("prompts.json"), model)
    save(dest,dict(files={f:sha((ROOT/f).read_bytes()) for f in LOCKS[name]}))
    print(name,check(dest))


if __name__ == "__main__":
    seal(sys.argv[1])
