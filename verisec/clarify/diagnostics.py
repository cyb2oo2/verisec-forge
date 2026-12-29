"""Supplementary measures kept separate from the locked main scoring code."""
from utils import read,sha,require,save,check,ROOT
from score import records
from feedback import measure
from switch import analyze
import sys


def compute():
    check("branch")
    data=records()
    d=measure()
    d["switch"]=analyze(data,read("switch/Q7.json"))
    return d


if __name__=="__main__":
    d=compute()
    if "--record" in sys.argv:
        require(not (ROOT/"feedback.json").exists(),"exists")
        save("feedback.json",d)
    require(sha(d)==sha(read("feedback.json")),"feedback drift")
    print(d["summary"]["matrix"]["1"])
    for k,c in d["switch"].items():
        print(k,[(a["best"],a["choice"],a["hit"]) for a in c["arms"]])
