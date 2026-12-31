"""Shared artifacts and adapters to previously published source handling."""
from pathlib import Path
import sys

HOME=Path(__file__).resolve().parent
TRACE=HOME.parent/"trace"
sys.path.insert(1,str(TRACE))
from common import encode, sha, owner, require, read as _read, save as _save
from collect import eligible
# collect also uses seek helpers. Keep trace ahead of the older domain module.
sys.path.remove(str(TRACE))
sys.path.insert(1,str(TRACE))


def read(name):
    return _read(HOME/name)


def save(name,obj,compact=True):
    _save(HOME/name,obj,compact)


def check(stage):
    pins=read(stage+".lock.json")
    for name,h in pins.items():
        require(sha((HOME/name).read_bytes())==h,"drift "+name)
    return sha(pins)


def frame():
    old=read("../trace/frame.json")
    names=list(eligible())
    require(set(names[:160])==set(old["tips"]) and len(names)==326,"frame drift")
    require(len(set(map(owner,names)))==len(names),"owners")
    return {r:"AB"[i%2] for i,r in enumerate(names[160:])}
