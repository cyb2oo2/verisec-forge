"""Freeze stages without overwriting any earlier digests."""
from datetime import datetime,timezone
import sys
from common import ROOT,read,save,sha,check,require

def seal(stage,paths):
    name=stage+".lock.json"
    require(not (ROOT/name).exists(),name)
    save(name,dict(utc=datetime.now(timezone.utc).isoformat(),files={p:sha((ROOT/p).read_bytes()) for p in paths}))

if __name__=="__main__":
    if sys.argv[1]=="protocol":
        seal("protocol",["PLAN.md","ENDPOINTS.md","projects.json","observed.json","screening.json",
             "seed.json","tasks.py","infer.py","seal.py","common.py","extract.py",
             "../models.json","../excluded.json","../origins.json"])
    if sys.argv[1]=="predictions":
        protocol=check("protocol.lock.json")
        paths=[]
        for model in read("../models.json"):
            path="raw/"+model+".json"
            data=read(path)
            require(data["model"]==model and data["protocol"]==protocol and len(data["records"])==1248,path)
            paths.append(path)
        seal("predictions",["protocol.lock.json",*paths])
