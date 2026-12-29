"""Standard-library replay, canary tests and optional independent upstream reconstruction."""
from itertools import combinations
from collections import Counter
from math import isfinite
from copy import deepcopy
from pathlib import Path
import argparse

from utils import read,check,sha,require,prior,norm,encode,ROOT
from family import OLD,CLOSED,TARGETS,PROJECTS,Panel,OPS
from prompts import update,jobs,ARMS,select,proposal,judge
from replay import untimed
from score import records,evaluate,MODELS


def manifest():
    for lock in ("policy","tiled","decisions","grading","release"):
        check(lock)
    owners={}
    frame=read("frame.json")
    old=prior()
    for k,p in PROJECTS.items():
        owner=p["repo"].split("/")[0].lower()
        require(p["split"]==owners.setdefault(owner,p["split"]),k)
        require(norm(p["repo"]) not in old and norm(k) not in old,k)
        require(frame["tips"][p["repo"]] and frame["counts"][p["repo"]]>0,k)
        require(6<=len(p["calls"])<=9 and len({sha(t["args"]) for t in p["calls"]})==len(p["calls"]),k)
        require([q["source"] for q in p["calls"][:3]]==["old","added","old"],k)
    require(len(owners)==25,"owner count")


def logs(data,full):
    for m in MODELS:
        log=read(f"raw/{m}.json")
        require(log["model"]==m and log["lock"]==check("tiled"),m)
        hist={}
        seq=("propose","first","second","judge") if m=="Q7" else ("first","second")
        require(set(log["stages"])==set(seq),m)
        for stage in seq:
            s=log["stages"][stage]
            prompts=jobs(data,m,stage,hist)
            # The upstream source excerpts are stored only in the external cache.
            if full or m!="Q7" or stage=="judge":
                require(sha(prompts)==s["prompts"],m+" "+stage+" prompt mismatch")
            require(set(s["records"])==set(prompts),m+" tasks")
            counts=Counter()
            for k,row in s["records"].items():
                n=len(prompts[k][1])
                require(len(row["scores"])==n and all(len(z)==n and all(map(isfinite,z)) for z in row["scores"]),k)
                require(len(row["ids"])==64,"ids")
                b=row["batch"]
                require(s["batches"][b]["arm"]==("propose" if stage=="propose" else k.split("/")[-1]),k)
                counts[b]+=n
            require(dict(counts)==dict(enumerate(b["positions"] for b in s["batches"])),"positions")
            update(s["records"],stage,hist)
        require(hist==log["history"],m+" path")


def noninterference(data):
    # Keep public artifacts and purchased replies fixed, replace every hidden
    # developer label by a distinct value and recompute all selector prompts.
    tests=0
    for k in PROJECTS:
        p=Panel(k,data)
        require(len(p.y)==len(p.inputs),"coverage")
        for asked in [()]+[(q,) for q in p.menu]:
            q=deepcopy(p)
            q.y=tuple(v if j in (0,*asked) else "redacted"+str(j) for j,v in enumerate(p.y))
            require(proposal(p)==proposal(q),k)
            for t in TARGETS:
                for arm in ("matrix","text","bare","old"):
                    mode=OLD if arm=="old" else CLOSED
                    s=p.space(t,mode)
                    z=q.space(t,mode)
                    require(select(s,arm,asked)==select(z,arm,asked),k+" hidden reply in prompt")
                    if arm=="old":
                        alternate=deepcopy(q)
                        alternate.new=tuple(None for _ in p.y)
                        alternate.rows["change"]={}
                        require(select(s,arm,asked)==select(alternate.space(t,mode),arm,asked),"future bank leak")
                    tests+=1
                if len(asked)==1:
                    second=next(i for i in p.menu if i not in asked)
                    path=(*asked,second)
                    r=deepcopy(q)
                    r.y=tuple(p.y[j] if j in (0,*path) else v for j,v in enumerate(q.y))
                    require(judge(p.space(t),path)==judge(r.space(t),path),"hidden target in judge")
    return tests


def certificates(cases):
    total=0
    for k,c in cases.items():
        if not c["eligible"]:continue
        for mode,d in c["spaces"].items():
            for t,s in d.items():
                axes=s["columns"]
                y=s["truth"]
                require(axes[0]==int(t) and (3-int(t)) not in axes,"target isolation")
                # Enumerate subsets independently, including sets larger than a minimum.
                success=[]
                for n in range(len(axes)):
                    for a in combinations(axes[1:],n):
                        left=[r for r in s["rows"] if all(r[axes.index(q)]==s["replies"][str(q)] for q in a)]
                        resolved={r[0] for r in left}=={y}
                        if resolved:success.append(list(a))
                        if mode==CLOSED:require(y in {r[0] for r in left},k+" true implementation lost")
                        total+=1
                best=len(success[0]) if success else None
                require(s["certificate"]==dict(minimum=best,paths=[a for a in success if len(a)==best]),k)
                for name,v in s["methods"].items():
                    if v["asked"] is None:continue
                    require(len(set(v["asked"]))==2 and set(v["asked"])<=set(axes[1:]),k)
                    for j,step in enumerate(v["steps"]):
                        require(step["hit"]==(sorted(v["asked"][:j]) in success),k+" "+name)
                        require(step["hit"]+step["wrong"]+step["defer"]==1,"status")
    return total


def rebuild(folder):
    from replay import execute
    from seal import metadata,titles
    from collect import directory
    rows,ans,views=execute(folder)
    require(sha(untimed(rows))==sha(untimed(read("replays.json"))),"execution drift")
    require(ans==read("answers.json") and metadata(views)==read("views.json"),"rebuild")
    require(sha(views)==read("observations.digest.json")["views"],"source context")
    require(len(dict(titles(folder)))==len(PROJECTS),"revision metadata")
    data=dict(views=views,replays=rows,answers=ans)
    file=folder/"pending.json"
    if not file.exists():file.write_bytes(encode(data))
    return data


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--sources",type=Path)
    a=p.parse_args()
    manifest()
    data=rebuild(a.sources) if a.sources else records()
    require(sha(data["answers"])==read("answers.digest.json")["digest"],"answers")
    require(sha(untimed(data["replays"]))==read("observations.digest.json")["replays"],"programs")
    if not a.sources:
        for v in data["views"].values():
            v.update(description="historical description",src="old source")
    logs(data,bool(a.sources))
    total=noninterference(data)
    results,cases=evaluate()
    require(sha(results)==sha(read("results.json")) and sha(cases)==sha(read("cases.json")),"score drift")
    sets=certificates(cases)
    print("Verified",len(PROJECTS),"projects,",total,"selector masking comparisons,",sets,"evidence subsets.")
    if a.sources:print("Both historical revisions, all cited values, titles and model prompt digests match.")


if __name__=="__main__":main()
