"""Post-hoc counterexample to the sole single-span apparent hit. No revised predictions."""
import argparse
import datetime as dt
from pathlib import Path
import sys
from common import ROOT, read, save, require, sha, check
from history import JOBS
from predicate import check_contract
from replay import invoke, prepare, without_time


def run(folder):
    w, = read("witnesses.json")[JOBS]
    times = w["args"][0]["progress"]
    start=dt.datetime.fromisoformat(times["run_started_at"])
    stop=dt.datetime.fromisoformat(times["run_stopped_at"])
    old,new=prepare(folder,JOBS,False),prepare(folder,JOBS,True)
    rows=[]
    for age in (0,1,60,3600,86329,86330,86400,604800):
        now=stop+dt.timedelta(seconds=age)
        class Frozen(dt.datetime):
            @classmethod
            def utcnow(cls):
                return now
        for _,env in [old,new]:
            env["datetime"]=Frozen
        rows.append(dict(seconds_after_stop=age,now=now.isoformat(),
                         before=invoke(JOBS,False,old,w["args"]),after=invoke(JOBS,True,new,w["args"])))
    return {JOBS:rows}


def summarize():
    w, = read("witnesses.json")[JOBS]
    values = read("clock.json")[JOBS]
    rule = read("diagnostics.json")["probe"]["details"][JOBS]["T"]["rule"]
    result=[]
    for r in values:
        age=r["seconds_after_stop"]
        old,new=r["before"]["value"],r["after"]["value"]
        require(old==age+w["expected"] and new==w["expected"], "clock drift")
        result.append([age,old,new,check_contract(rule,w["args"],old),check_contract(rule,w["args"],new)])
    return result


if __name__=="__main__":
    p = argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    p.add_argument("--record",action="store_true")
    a=p.parse_args()
    check("judgments.lock.json")
    sys.path[:0]=[str(a.folder/d) for d in ("deps","bitdeps")]
    v=run(a.folder)
    if a.record:
        require(not (ROOT/"clock.json").exists(), "no overwrite")
        save("clock.json",v)
    else:
        require(sha(without_time(v))==sha(without_time(read("clock.json"))),"timing mismatch")
    print(summarize())
