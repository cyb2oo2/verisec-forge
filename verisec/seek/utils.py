"""Common artifact and archive helpers for the active search study."""
from pathlib import Path
import json
import re
from hashlib import sha256

ROOT=Path(__file__).resolve().parent


def encode(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()


def sha(value):
    if isinstance(value,str):
        value=value.encode()
    return sha256(value if isinstance(value,bytes) else encode(value)).hexdigest()


def read(f):
    return json.loads((ROOT/f).read_bytes())


def save(f,x,compact=False):
    p=ROOT/f
    p.parent.mkdir(exist_ok=True,parents=True)
    p.write_bytes((encode(x) if compact else json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False).encode())+b"\n")


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def check(lock):
    d=read(lock+".lock.json")
    for f,h in d.items():
        require(sha((ROOT/f).read_bytes())==h,"changed "+f)
    return sha(d)


def norm(x):
    return sha(re.sub("[^a-z0-9]","",x.split("/")[-1].lower()))


def prior():
    old=set(read("../excluded.json")+read("../acquire/screen.json")["previous_candidates"]+read("../intent/pool.json")["prior"])
    for group in (read("../origins.json")["projects"],read("../contracts/projects.json"),read("../acquire/projects.json"),read("../intent/projects.json")):
        for k,d in group.items():
            old.update([norm(k),norm(d.get("repo") or d.get("project") or k)])
    return old|set(map(norm,read("../identify/frame.json")["projects"]))

def used():
    old=set()
    for group in (read("../origins.json")["projects"],read("../contracts/projects.json"),read("../acquire/projects.json"),read("../intent/projects.json"),read("../clarify/projects.json")):
        for k,d in group.items():
            old.update([norm(k),norm(d.get("repo") or d.get("project") or k)])
    return old|set(map(norm,read("../identify/frame.json")["projects"]))

def forbidden():
    return prior()|used()|set(map(norm,read("../clarify/frame.json")["tips"]))|set(map(norm,read("../revise/frame.json")["tips"]))|set(map(norm,read("../revise/development.json")["tips"]))
