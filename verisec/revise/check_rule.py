"""Evaluate a restricted expression against parent checks. Future calls require --history."""
import argparse
import sys
import warnings
from language import status,predict,plain
from utils import *

def compare(text,rows):
    good=empty=wrong=0
    first=None
    for r in rows:
        z=predict(text,r["x"])
        if z==r["y"]:good+=1
        else:
            if z is None:empty+=1
            else:wrong+=1
            if first is None:
                first=dict(arguments=r["x"],expected=r["y"],predicted=z)
                if "line" in r:first["line"]=r["line"]
    return dict(checks=len(rows),passed=good,wrong=wrong,missing=empty,first_failure=first)

def review(text,parent,later=None):
    require(parent,"expected at least one assertion")
    n=len(parent[0]["x"])
    require(n in (1,2,3) and all(len(q["x"])==n and type(q["y"]) in (int,str) and
        all(type(v) in (int,str) for v in q["x"]) for q in parent),"invalid examples")
    stage=status(text,n)
    z=compare(text,parent)
    result=dict(expression=plain(text),status=stage,parent=z,
                decision="survives" if z["passed"]==len(parent) else "reject")
    if later is not None:
        for label,changed in (("changed",True),("unchanged",False)):
            result[label]=compare(text,[r for r in later if (r["before"]!=r["y"])==changed])
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    source=parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--case",help="Public function name")
    source.add_argument("--file",type=Path,help="Array of {x: positional arguments, y: expected} parent tests")
    parser.add_argument("--expr",help="Candidate Python output expression on x, y, z")
    parser.add_argument("--model",choices=["Q7","Q1","DS"],default="Q7")
    parser.add_argument("--arm",choices=["seed","masked","adaptive","fixed","refute"],default="seed")
    parser.add_argument("--history",action="store_true",help="Include separately labeled future tests")
    opt=parser.parse_args()
    if opt.file:
        require(opt.expr and not opt.history,"custom tests require --expr, no --history")
        result=review(opt.expr,json.loads(opt.file.read_bytes()))
    else:
        cases=read("cases.json")
        keys=[k for k,m in cases.items() if m["fn"]==opt.case]
        if len(keys)!=1:parser.error("choose "+", ".join(m["fn"] for m in cases.values()))
        k=keys[0]
        p=cases[k]
        i=p["blind"]
        rec=read("raw/blind/"+opt.model+".json")["records"]
        proposal=rec[opt.arm].get(i,rec["seed"][i])["text"] if opt.expr is None else opt.expr
        rows=read("answers.json")[k]
        result=review(proposal,[r for r in rows if r["origin"]=="parent"],
                      [r for r in rows if r["origin"]=="added"] if opt.history else None)
        result.update(test=p["test"],parent_revision=p["b"])
    print(json.dumps(result,indent=2,ensure_ascii=True))

if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    main()
