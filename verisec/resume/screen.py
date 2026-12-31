"""Collect and cross concrete, reachable states. No neural outputs are used."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from collections import Counter,defaultdict
from base import *
from spec import *
from source import loop_info
from worker import load_function,safe,BUILT,ast,builtins


def compile_recorder(code,info):
    mod=ast.parse(code)
    f=mod.body[0]
    require(safe(f) and loop_info(code)==info,"loop")
    loc=[]
    loop=f.body[-2]
    record=ast.parse("_audit_capture(_audit_scope())").body[0]
    loop.body.insert(0,record)
    env={"__builtins__":{k:getattr(builtins,k) for k in BUILT},
         "_audit_capture":lambda row:loc.append(dict(row)),"_audit_scope":locals}
    exec(compile(ast.fix_missing_locations(mod),"<bounded declaration>","exec"),env)
    return env["evaluate"],loc


def bounded(fn):
    ticks=0
    def guard(frame,event,arg):
        nonlocal ticks
        if frame.f_code.co_filename!="<bounded declaration>":
            return None
        ticks+=1
        if ticks>1800:
            raise ValueError("limit")
        return guard
    sys.settrace(guard)
    try:
        return fn()
    finally:
        sys.settrace(None)


def sample(u,ref):
    meta=u["meta"]
    family,info=meta["family"],meta["loop"]
    plain=load_function(u["plain"])[0]
    code,log=compile_recorder(u["code"],info)
    prefix={}
    for i,x in enumerate(product(grid(family),repeat=5)):
        log.clear()
        a=list(x)
        b=list(x)
        y,z=bounded(lambda:(plain(a),code(b)))
        if type(y)!=int or type(z)!=int or y!=z or y!=ref[family][i] or a!=b or a!=list(x):
            return "other behavior",{}
        if len(log)!=5-info["start"]:
            return "iteration",{}
        row=log[-2]
        if row.pop("items")!=a or row.pop(info["target"])!=(3 if info["mode"]=="index" else x[3]):
            return "iterator",{}
        if not all(type(s)==int and -99<=s<=99 for s in row.values()):
            return "non-scalar",{}
        p=x[:3]
        if prefix.setdefault(p,row)!=row:
            return "lookahead",{}
    return "checked",prefix


def cross(k,meta,prefix,ref):
    family,info=meta["family"],meta["loop"]
    groups=defaultdict(lambda:defaultdict(list))
    for p,state in prefix.items():
        for var,v in state.items():
            if 0<=v<=9:
                other=tuple(sorted((n,y) for n,y in state.items() if n!=var))
                groups[var,other,p[-1] if info["previous"] else None][v].append(p)
    out=[]
    suffixes=list(product(grid(family),repeat=2))
    for (var,other,_),vs in sorted(groups.items()):
        for a,b in combinations(sorted(vs),2):
            # A fixed pair per unordered checkpoint contrast. Prefer matching the previous input.
            r,s=min(product(vs[a],vs[b]),key=lambda pair:(pair[0][-1]!=pair[1][-1],sha([k,"hist",pair])))
            valid=[[],[]]
            for t in suffixes:
                y,z=[value(ref,family,p+t) for p in (r,s)]
                if min(y,z)<0 or max(y,z)>9 or {a,b}&{y,z}:
                    continue
                valid[int(y==z)].append((t,y,z))
            if all(valid):
                out.append(dict(var=var,rest=dict(other),states=[a,b],prefixes=[r,s],active=valid[0],inert=valid[1]))
    return out


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    ref=specs()
    old=read("../trace/frame.json")
    used={old["roster"][i]["view"] for pair in old["pairs"] for i in pair["units"]}
    logs={}
    cases={}
    units=read(d/"pool.json")
    for j,(k,u) in enumerate(units.items()):
        m=u["meta"]
        status="previous view"
        rows=[]
        if m["view"] not in used:
            try:
                status,prefix=sample(u,ref)
                if status=="checked":
                    rows=cross(k,m,prefix,ref)
                    status="eligible" if rows else "no contrast"
            except (ValueError,TypeError,NameError,IndexError,ZeroDivisionError,KeyError,OverflowError) as e:
                status="exception "+type(e).__name__
        logs[k]=dict(**m,status=status,contrasts=len(rows))
        if rows:
            cases[k]=rows
        if j%50==0:
            print(j,len(units),len(cases),flush=True)
    save(d/"roster.json",logs)
    save(d/"blocks.json",cases)
    print(Counter(m["status"]for m in logs.values()))
    names=frame()
    for group in "AB":
        pos=[m for m in logs.values() if m["contrasts"] and names[m["repo"]]==group]
        print(group,len(set(m["repo"]for m in pos)),len(set(m["shape"] for m in pos)),Counter(m["family"] for m in pos))
