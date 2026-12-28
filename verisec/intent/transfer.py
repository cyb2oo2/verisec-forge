"""Within-defect sensitivity, not an independent estimate. See AUDIT_PLAN.md."""
import argparse
import contextlib
import datetime as dt
import io
from pathlib import Path
import sys
from common import ROOT, check, read, save, require, sha
from history import JOBS, RTF
from replay import invoke, prepare, without_time
from score import hypotheses, predict, POLICIES


def schedule(k):
    history, = read("witnesses.json")[k]
    if k == JOBS:
        start = dt.datetime(2023, 3, 5, 13, 31, 29)
        for n in (1,17,60,71,91,119,301,3600,90000):
            end = start + dt.timedelta(seconds=n)
            p = {"run_started_at": start.isoformat(), "run_finished_at": None}
            stopped = dict(p,run_stopped_at=end.isoformat())
            finished = dict(p,run_finished_at=end.isoformat())
            yield n,[dict(progress=stopped)],[dict(progress=finished)],n,n
    else:
        original = history["expected"].splitlines()[-1]
        src = history["args"][0]
        def quoted(s):
            return "".join("\\'%02x" % b for b in s.encode("cp936"))
        require(len(original)==8 and quoted(original) in src, k)
        for n in range(1,8):
            text = original[n:]+original[:n]
            control = "Letters"+str(n)
            yield (n, [src.replace(quoted(original),quoted(text))], [src.replace(quoted(original),control)],
                   history["expected"].replace(original,text), history["expected"].replace(original,control))


def run(folder):
    res = {}
    for k in (JOBS, RTF):
        res[k]=[]
        old,new=prepare(folder,k,False),prepare(folder,k,True)
        for n,a,b,v,w in schedule(k):
            for group,inputs,target in (("challenge",a,v),("control",b,w)):
                with contextlib.redirect_stdout(io.StringIO()):
                    item=dict(suite=group, variant=n, args=inputs, expected=target,
                              before=invoke(k,False,old,inputs),after=invoke(k,True,new,inputs))
                res[k].append(item)
    return res


def report():
    h = hypotheses()
    summary = {}
    for k,rows in read("transfer.json").items():
        expected = [(n,g,x,y) for n,a,b,v,w in schedule(k) for g,x,y in (("challenge",a,v),("control",b,w))]
        out = {m:dict(hits=[],false=[],fixed=[],clean=[]) for m in POLICIES}
        errors = []
        for (n,g,x,y),row in zip(expected,rows,strict=True):
            require(sha([n,g,x,y])==sha([row["variant"],row["suite"],row["args"],row["expected"]]), k)
            old,new=row["before"],row["after"]
            if not old["normal"] or not new["normal"]:
                errors.append([n,g])
                continue
            require(new["value"]==y and (old["value"]==y)==(g=="control"), k)
            a,b=predict(k,h[k],x,old),predict(k,h[k],x,new)
            for m in POLICIES:
                if g=="challenge":
                    if a[m]=="alarm" and b[m]=="pass":
                        out[m]["hits"].append(n)
                    if b[m]=="alarm":
                        out[m]["fixed"].append(n)
                elif a[m]=="alarm":
                    out[m]["false"].append(n)
        for z in out.values():
            z["clean"]=sorted(set(z["hits"])-set(z["false"]))
        summary[k]=dict(n=len(rows)//2,errors=errors,policies=out)
    return summary


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    p.add_argument("--record",action="store_true")
    a=p.parse_args()
    sys.path[:0]=[str(a.folder/d) for d in ("deps","bitdeps")]
    check("judgments.lock.json")
    data=run(a.folder)
    if a.record:
        require(not (ROOT/"transfer.json").exists(),"no overwrite")
        save("transfer.json",data)
    else:
        require(sha(without_time(data))==sha(without_time(read("transfer.json"))),"transfer drift")
    for k,v in report().items():
        print(k,v["n"],v["errors"],{m:t for m,t in v["policies"].items() if any(t.values())})
