"""Aggregate frozen calls, separate measurement diagnostics and actual inference budgets."""
import sys
from tasks import *
from score import grade
from cross import scenarios,evaluate
from format_audit import audit

PHASES=("blind","canary","judge","cross/canary")

def load():
    meta=read("cases.json")
    views={k:dict(v,code="") for k,v in read("inputs.json").items()}
    answers=read("answers.json")
    logs={m:{s:read(f"raw/{s}/{m}.json") for s in PHASES} for m in MODELS}
    return meta,views,answers,logs

def costs(log):
    arms={}
    for arm,records in log["records"].items():
        batches=[z for z in log["batches"] if z["arm"]==arm]
        arms[arm]=dict(calls=len(records),input=sum(z["tokens_in"] for z in records.values()),
            output=sum(z["tokens_out"] for z in records.values()),seconds=round(sum(z["seconds"] for z in batches),4))
    total={k:round(sum(q[k] for q in arms.values()),4) for k in ("calls","input","output","seconds")}
    return dict(arms=arms,**total,wall=round(log["wall"],4),load=round(log["load"],4),peak=log["peak"])

def summary():
    meta,views,answers,logs=load()
    scores=grade(meta,views,answers,logs,read("probes.json"))
    matrix=scenarios(views,meta,answers)
    transport=audit(views,meta,answers,logs,read("format.json"))
    for m in MODELS:
        d=scores[m]
        d["cost"]={s:costs(logs[m][s]) for s in PHASES}
        d["stress"]=evaluate(logs[m]["cross/canary"]["records"],matrix,meta,d["judgments"])
        d["transport"]=transport[m]
    return scores

if __name__=="__main__":
    out=summary()
    if "--check" in sys.argv:require(out==read("results.json"),"drift")
    else:save("results.json",out)
    for m,d in out.items():
        print(m,d["groups"]["repairs"]["judge"]["arms"]["words"])
