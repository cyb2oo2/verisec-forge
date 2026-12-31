"""Bounded scalar call screening in a separate, isolated process."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from rules import *
from corpus import LABEL
from worker import load_function


def bounded(f):
    events=0
    def trace(fp,event,arg):
        nonlocal events
        if fp.f_code.co_filename!="<bounded declaration>":
            return None
        events+=1
        if events>1800:
            raise ValueError("step limit")
        return trace
    sys.settrace(trace)
    try:
        return f()
    finally:
        sys.settrace(None)


def qualify(u):
    plain,view=[load_function(u[k])[0] for k in ("plain","code")]
    options=list(LABEL[u["meta"]["fn"].lower().replace("_","")])
    for i,items in enumerate(domain(options[0])):
        p,v=list(items),list(items)
        a,b=bounded(lambda:(plain(p),view(v)))
        if type(a)!=int or type(b)!=int or a!=b or p!=v:
            return "type or transform",None
        options=[n for n in options if labels(n)[i]==a]
        if not options:
            return "other behavior",None
    return "eligible",options[0]


def used():
    t,r=read("../trace/frame.json"),read("../resume/panel.json")
    return ({t["roster"][k]["view"]for pair in t["pairs"] for k in pair["units"]}|
            {r["roster"][x["unit"]]["view"] for x in r["selected"]})


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    data=read(d/"pool.json")
    roster={}
    old=used()
    for i,(k,u) in enumerate(data.items()):
        try:
            mark,fam=qualify(u) if u["meta"]["view"] not in old else ("old body",None)
        except (ValueError,TypeError,NameError,IndexError,KeyError,ZeroDivisionError,OverflowError) as e:
            mark,fam="exception "+type(e).__name__,None
        roster[k]=dict(**u["meta"],status=mark,family=fam)
        if i%60==0:
            print(i,len(data),flush=True)
    save(d/"roster.json",roster)
    print(Counter(r["status"]for r in roster.values()))
    for g in "AB":
        names=frame()
        print(g,Counter(r["family"]for r in roster.values() if names[r["repo"]]==g))
