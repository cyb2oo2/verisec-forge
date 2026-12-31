"""Replay the chosen source bodies. Validate loop observations by CPython line events."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from worker import load_function,run,ast
from domain import *


def line_events(source, xs, watch):
    # No trailing recorder in this version. Inspect at the next loop test.
    fn,_,_=load_function(source)
    header=next(n.lineno for n in ast.parse(source).body[0].body if type(n) in (ast.For,ast.While))
    events=[]
    budget=0
    def callback(frame,event,arg):
        nonlocal budget
        if frame.f_code is not fn.__code__:
            return None
        budget+=1
        require(budget<2500,"line budget")
        if event=="line" and frame.f_lineno==header:
            if not events:
                events.append(None)
            elif watch.startswith("max("):
                events.append(max(frame.f_locals[watch[4:-1]]))
            else:
                events.append(frame.f_locals[watch])
        return callback
    try:
        sys.settrace(callback)
        y=fn(list(xs))
    finally:
        sys.settrace(None)
    return y,events[1:]


def replay(d):
    check("protocol")
    bodies=read(d/"selected.json")
    frame=read("frame.json")
    records=read("traces.json")
    require(set(bodies)==set(records),"roster")
    gold=vectors()
    n=0
    for k,b in bodies.items():
        m=frame["roster"][k]
        require(sha(b["code"])==m["view"] and sha(b["plain"])==m["canonical"],"pin")
        values,states,_=run(b,DOMAIN)
        require(values==gold[m["family"]],"returns")
        watch=records[k]["watch"]
        for index,c in records[k]["calls"].items():
            i=int(index)
            require(values[i]==c["result"] and [z[watch] for z in states[i]]==c["states"],"state")
            y,trace=line_events(b["code"],DOMAIN[i],watch)
            require(y==values[i] and trace==c["states"],f"line events {k} {i}: {trace} vs {c['states']}")
            n+=1
    print(len(bodies)*len(DOMAIN)*2,"declaration invocations,",n,"uninstrumented line traces verified")


if __name__=="__main__":
    replay(Path(sys.argv[1]).resolve())
