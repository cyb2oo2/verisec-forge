"""Isolated validation of all selected original calls and displayed interventions."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from make import *
from worker import load_function,safe,BUILT,builtins
from screen import sample
from spec import specs,value


def observe(src,x,slot,mode,bodylen):
    tree=ast.parse(src)
    f=tree.body[0]
    require(len(tree.body)==1 and isinstance(f,ast.FunctionDef) and safe(f),"syntax")
    if mode=="resume":
        require(f.name=="resume" and not f.args.args and not f.decorator_list and not f.args.defaults,"resume")
        env={"__builtins__":{k:getattr(builtins,k) for k in BUILT}}
        exec(compile(tree,"<bounded declaration>","exec"),env)
        fn=env["resume"]
        visits={f.body[-1-2*(bodylen+1)+1].lineno,f.body[-1-(bodylen+1)+1].lineno}
        args=[]
    else:
        fn=load_function(src)[0]
        loop=f.body[-2]
        visits={loop.body[0 if mode=="natural" else 1].lineno}
        args=[list(x)]
    snapshots=[]
    steps=0
    def trace(frame,event,arg):
        nonlocal steps
        if frame.f_code!=fn.__code__:
            return None
        steps+=1
        require(steps<=1800,"iteration budget")
        if event=="line" and frame.f_lineno in visits|{f.body[-1].lineno}:
            snapshots.append(dict(frame.f_locals))
        return trace
    sys.settrace(trace)
    try:
        y=fn(*args)
    finally:
        sys.settrace(None)
    require(len(snapshots)>=3 and type(y)==int,"line events")
    return y,snapshots[-3:]


def run(units,panel,all_inputs=True):
    ref=specs()
    trajectories={}
    n=0
    for sel in panel["selected"]:
        k=sel["unit"]
        u=units[k]
        src=u["code"]
        m=panel["roster"][k]
        require(sha(src)==m["view"] and sha(u["plain"])==m["canonical"],"body")
        if all_inputs:
            status,_=sample(u,ref)
            require(status=="checked",k+" domain mismatch")
        bodylen=len(ast.parse(src).body[0].body[-2].body)
        for b in sel["blocks"]:
            slot,dead,step=names(src,b["id"])
            target=m["loop"]["target"]
            observed={}
            for key,y in cells(b):
                t,mode,i,j=key
                tail=b["tails"][t]
                items=b["prefixes"][i]+tail
                h=j if mode=="live" else i
                require(y==value(ref,m["family"],b["prefixes"][h]+tail),"alternative return")
                text=program(src,b,tail,mode,j)
                z,states=observe(text,items,slot,mode,bodylen)
                require(y==z,"intervention return "+uid(b,key))
                def scalars(row):
                    return {a:v for a,v in row.items() if a not in ("items",target,dead,step)}
                require(scalars(states[0])==dict(b["rest"],**{slot:b["states"][h]}),"single variable intervention")
                require((mode=="dead")==(dead in states[0]),"dead write")
                if mode=="dead":
                    require(states[0][dead]==b["states"][j],"placebo")
                observed[key]=[scalars(r) for r in states]
                n+=1
            for key,data in observed.items():
                t,mode,i,j=key
                h=j if mode=="live" else i
                require(data==observed[t,"natural",h,h],"downstream local state mismatch "+str(key))
            trajectories[b["id"]]=dict(slot=slot,dead=dead,step=step,
                observed=[[[s[slot] for s in observed[t,"natural",i,i]]for i in range(2)] for t in range(2)])
    print("Verified",n,"rendered calls and scalar trajectories.",flush=True)
    if all_inputs:
        print(2*3125*len(units),"finite-domain declaration calls.",flush=True)
    return trajectories


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    records=run(read(d/"selected.json"),read("panel.json"))
    if "--save" in sys.argv:
        save("trajectories.json",records)
    else:
        require(read("trajectories.json")==records,"observation drift")
