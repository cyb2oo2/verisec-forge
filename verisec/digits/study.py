"""Study utilities. Keep the published definitions of the earlier cohorts intact."""
import sys
import json
from pathlib import Path
from collections import Counter,defaultdict

HOME=Path(__file__).resolve().parent
RESUME=HOME.parent/"resume"
sys.path.insert(1,str(RESUME))
import base as previous
from common import encode,sha,owner,require,read as reader,save as writer
from utils import norm,forbidden

MODELS=("Q7","Q1","DS")


def read(f):
    return reader(HOME/f)


def save(f,obj):
    writer(HOME/f,obj,True)


def check(stage):
    pins=read(stage+".lock.json")
    for f,h in pins.items():
        require(sha((HOME/f).read_bytes())==h,"changed "+f)
    return sha(pins)


def owners():
    old=set(map(owner,(HOME/"../trace/sources.txt").read_text(encoding="utf8").split()))
    for path,fields in (("seek/screen",("primary","extra")),("invariance/frame",("primary","extra")),
                        ("clarify/frame",("tips",)),("revise/frame",("tips",)),("revise/development",("tips",))):
        for field in fields:
            old.update(map(owner,read("../"+path+".json")[field]))
    excluded=forbidden()
    pool=set(r for page in read("sources.json")["pages"] for r in page)
    for r in sorted(pool,key=lambda z:sha(["digits-owner-v1",z])):
        if owner(r) in old or norm(r) in excluded:
            continue
        old.add(owner(r))
        yield r


def frame(n=160):
    return {r:"AB"[i%2] for i,r in enumerate(list(owners())[:n])}
