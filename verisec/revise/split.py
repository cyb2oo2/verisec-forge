"""Construct the model-facing packet from parent material only."""
from utils import *
import sys

REVIEW={
"0b4623da":["conflict","The parent explicitly says bytes. Switching to runes changes that contract."],
"0ff57c88":["repair","Single nonempty input disappears during case conversion. Parent purpose and surrounding examples support preserving a character."],
"692d1b89":["repair","Leading whitespace makes lower camel start uppercase. Explicitly contrary to the named and documented result."],
"579df9ae":["repair","Acronym adjacent to a capitalized word loses a word boundary. Existing table tests initialisms and internal word capitalization separately. Boundary conventions are not uniquely specified."],
"ea50bfdd":["repair","Non-ASCII lowercase letters break a word and change another letter inside it. Parent describes word initials."],
"51b988f2":["convention","Promoting at a rounded threshold is a formatting convention. The change title describes promotion without asserting a bug."],
"40bf541c":["repair","Signed rank suffixes disagree with English ordinals. No explicit negative scope in the parent examples."],
"940609b2":["exception","Ordinary return criterion fails on the new regression."],
"0f4d7952":["repair","An irregular ending is applied to the wrong English noun. English knowledge is external to tests."],
"172712df":["repair","The first two sequence positions ignore the supplied seeds while later positions use them. The tests used unit seeds."],
}

def parts(meta):
    good=[k for k,v in meta.items() if v["role"]=="repair"]
    owners=[meta[k]["repo"].split("/")[0].lower() for k in good]
    require(len(set(owners))==len(owners),"owner collision")
    ranking=sorted(good,key=lambda k:sha(meta[k]["repo"].split("/")[0].lower()))
    return {k:("main" if ranking.index(k)%2 else "confirm") if k in good else "contrast" for k in meta}

def order(rows,tag):
    return sorted(rows,key=lambda r:sha([tag,r["x"]]))

def show(rows):
    return [dict(x=r["x"],y=r["y"]) for r in rows]

def select(rows):
    parent=order([r for r in rows if r["origin"]=="parent"],"parent-v1")
    require(len(parent)>=4,"parent checks")
    return show(parent[1:3]),show(parent[3:9]),parent[0]

def targets(rows):
    wrong=[r for r in rows if r["origin"]=="added" and r["y"]!=r["before"]]
    return order(wrong,"new-v1")[0],select(rows)[2]

def name(key):
    return sha("blind/"+key)[:10]

def digest(meta,views,answers):
    return dict(meta=sha(meta),views=sha(views),answers=sha(answers))

def split(audit):
    meta,views,answers={},{},{}
    require(set(audit)==set(REVIEW),"frame")
    for k,(role,note) in REVIEW.items():
        a=audit[k]
        if role=="exception":
            require(a["reason"].startswith("panic:"),"exception")
            continue
        m=a["meta"]
        n,j,w,b,c=m["counts"]
        require(n>=4 and w>=1 and b==c==0,"failed replay")
        seed,pool,_=select(a["rows"])
        meta[k]=dict(**m,role=role,note=note,blind=name(k))
        views[name(k)]=dict(fn=m["fn"],types=m["types"],code=a["view"],seed=seed,pool=pool)
        answers[k]=a["rows"]
    for k,group in parts(meta).items():meta[k]["group"]=group
    return meta,views,answers

if __name__=="__main__":
    d=Path(sys.argv[1])
    meta,views,answers=split(json.loads((d/"audit.json").read_bytes()))
    for group in ("main","confirm","contrast"):
        print(group,[v["fn"] for v in meta.values() if v["group"]==group])
    if "--check" in sys.argv:
        require(digest(meta,views,answers)==read("panel.digest.json"),"panel drift")
    else:
        require(not (ROOT/"panel.digest.json").exists(),"sealed")
        save("cases.json",meta)
        save("panel.digest.json",digest(meta,views,answers))
        (d/"blind.json").write_bytes(encode(views))
        (d/"answers.json").write_bytes(encode(answers))
