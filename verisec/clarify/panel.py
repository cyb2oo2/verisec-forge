"""Choose projects and example coordinates and commit to all replies before inference."""
from pathlib import Path
from collections import Counter
import json
import sys
from utils import norm,prior,require,sha,save,read,ROOT
from mine import blobs
from extract import groups

# Positions in the archived sorted hit list. Exclude external imports, ambiguous
# local bindings, distribution bundles, a formatter fork, and stateful methods.
PICK=[0,1,2,3,4,5,8,16,19,21,23,24,25,29,33,37,38,40,41,45,48,50,51,52,53,54,55,56,58,60,62]
EXTRA={5:['src/constants.js','src/helpers.js'],48:['src/helpers.js'],53:['irregular.json']}
METHOD={0:'parse',5:'filesize',37:'slice',56:'roundTo',60:'round',62:'trimTrailingLines'}


def order(p):
    return (not p['flagged'],p['fresh']<2,len(p['unit']),-min(10,p['fresh']),-min(18,p['shared']))


def fetch(folder,p):
    files=[p["unit"][0],p["test"],*p['extra']]
    return blobs(folder,p["repo"],(p[t]+":"+f for t in ("base","change") for f in files))


def keys(repo,g):
    return sorted(g,key=lambda i:sha([71463,repo,i]))


def build(p,raw):
    r=p["repo"]
    old,new=(groups(raw[p[t]+":"+p["test"]])[p["fn"]] for t in ("base","change"))
    require(sha([old,new])==p["ids"],r)
    common=keys(r,[k for k in old if k in new and sha(old[k]["y"])==sha(new[k]["y"])])
    fresh=keys(r,new.keys()-old.keys())
    require(len(common)==p["shared"] and len(fresh)==p["fresh"],r)
    # Always separate the two targets and the initial example from the question pool.
    head=common[:1]+fresh[:1]+common[1:2]
    pool=fresh[1:4]+common[2:]+fresh[4:]
    pick=keys(r,pool[:6])
    require(len(pick)>=3 and len(set(head+pick))==len(head+pick),r)
    def record(k):
        item=new[k]
        return dict(args=item["args"],source="old" if k in old else "added",
                    old=old[k]["lines"] if k in old else None,
                    lines=item["lines"],commitment=sha(item))
    return [record(k) for k in head+pick],[new[k]["y"] for k in head+pick]


def snapshots(p,raw):
    return {s:{k[41:]:sha(v) for k,v in raw.items() if k.startswith(p[s]+":")} for s in ("base","change")}


def freeze(folder):
    data=json.loads((folder/"screen.json").read_bytes())
    pool={r:sorted(d["hits"],key=order) for r,d in data.items() if d.get("hits")}
    names=sorted(pool)
    owners=sorted({names[j].split('/')[0].lower() for j in PICK},key=lambda s:sha([71463,s]))
    hold=set(owners[::3])
    projects={}
    secret={}
    for j in PICK:
        r=names[j]
        k=r.split("/")[-1]
        require(norm(k) not in prior() and k not in projects,k)
        p=dict(pool[r][0],key=j,extra=EXTRA.get(j,[]),method=METHOD.get(j),
               split="confirmation" if r.split("/")[0].lower() in hold else "main")
        raw=fetch(folder,p)
        p["snapshots"]=snapshots(p,raw)
        p["calls"],secret[k]=build(p,raw)
        projects[k]=p
    require(not (ROOT/"projects.json").exists(),"exists")
    save("projects.json",projects)
    save("answers.digest.json",dict(digest=sha(secret)))
    save("frame.json",dict(tips=json.loads((folder/"tips.json").read_bytes()),
         mapping={s:v["repo"] if v else None for s,v in json.loads((folder/"registry.json").read_bytes()).items()},
         counts={r:len(d.get("hits",[])) for r,d in data.items()},screen=sha(data)))
    return projects


def restore(folder):
    from collect import directory,git
    for k,p in read("projects.json").items():
        loc=directory(folder,p["repo"])
        if not loc.exists():
            loc.parent.mkdir(exist_ok=True,parents=True)
            git("clone","--quiet","--bare","--no-tags","--single-branch","https://github.com/"+p["repo"]+".git",loc,timeout=160)
        require(git("-C",loc,"rev-parse",p["change"]+"^").decode().strip()==p["base"],k)
        raw=fetch(folder,p)
        require(snapshots(p,raw)==p["snapshots"],k)
        calls,answers=build(p,raw)
        require(calls==p["calls"],k)
        yield k,p,raw,answers


if __name__=="__main__":
    folder=Path(sys.argv[1])
    if "--record" in sys.argv:freeze(folder)
    secret={k:answers for k,p,raw,answers in restore(folder)}
    require(sha(secret)==read("answers.digest.json")["digest"],"receipt commitment")
    print(len(secret),Counter(p["split"] for p in read("projects.json").values()),Counter(len(a)-3 for a in secret.values()))
