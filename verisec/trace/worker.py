"""Evaluate an allowlisted single declaration under a bounded interpreter budget."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from mine import safe, BUILT, ast
from domain import *
import builtins
import math


def tracked(f):
    loop=next(s for s in f.body if type(s) in (ast.For,ast.While))
    written=set()
    for n in ast.walk(loop):
        if type(n) in (ast.Assign,ast.AugAssign):
            for t in (n.targets if type(n)==ast.Assign else [n.target]):
                written.update(z.id for z in ast.walk(t) if type(z)==ast.Name and type(z.ctx)==ast.Store)
                if type(t)==ast.Subscript and type(t.value)==ast.Name:
                    written.add(t.value.id)
    returned={z.id for z in ast.walk(f.body[-1]) if type(z)==ast.Name}
    return sorted(written-{"items"},key=lambda k:(k not in returned,sha(["watch",k])))


def watches(scope,keys):
    record={}
    for key in keys:
        v=scope.get(key)
        if type(v)==int and 0<=v<=9:
            record[key]=v
        if type(v)==list and v and len(v)<=32 and all(type(x)==int and 0<=x<=9 for x in v):
            record["max("+key+")"]=max(v)
    return record


def load_function(src,inject=False):
    module=ast.parse(src)
    require(len(module.body)==1 and type(module.body[0])==ast.FunctionDef,"declaration")
    f=module.body[0]
    require(safe(f) and len(f.args.args)==1 and not any([f.args.defaults,f.decorator_list,f.args.kw_defaults,
        f.args.args[0].annotation, f.returns,f.args.posonlyargs,f.args.kwonlyargs,f.args.vararg,f.args.kwarg]),"restricted syntax")
    require(f.name.isidentifier() and not f.name.startswith("_"),"name")
    require(not any(isinstance(n,ast.Call) and n.func.id==f.name for n in ast.walk(f)),"recursion")
    out=[]
    keys=tracked(f) if inject else []
    env={"__builtins__":{k:getattr(builtins,k) for k in BUILT}}
    if inject:
        loop=next(s for s in f.body if type(s) in (ast.For,ast.While))
        loop.body.append(ast.parse("_audit_record(_audit_env())").body[0])
        ast.fix_missing_locations(module)
        env.update(_audit_env=locals,_audit_record=lambda s:out.append(watches(s,keys)))
    exec(compile(module,"<bounded declaration>","exec"),env)
    return env[f.name],out,keys


def run(unit,inputs):
    fn,_,_=load_function(unit["plain"])
    trace,rows,keys=load_function(unit["code"],True)
    values=[]
    events=[]
    budget=0
    def guard(frame,event,arg):
        nonlocal budget
        if frame.f_code.co_filename!="<bounded declaration>":
            return None
        budget+=1
        if budget>2200:
            raise ValueError("step limit")
        return guard
    try:
        sys.settrace(guard)
        for x in inputs:
            budget=0
            a=fn(list(x))
            rows.clear()
            b=trace(list(x))
            if type(a)!=int or type(b)!=int or a!=b:
                raise ValueError("non-integer or changed")
            values.append(a)
            events.append(list(rows))
    finally:
        sys.settrace(None)
    return values,events,keys


def assess(d):
    pool=read(d/"pool.json")
    specs={sha(v):a for a,v in vectors().items()}
    log={}
    for i,(k,u) in enumerate(pool.items()):
        if i%80==0:
            print(i,len(pool),flush=True)
        try:
            values,events,keys=run(u,DOMAIN)
            family=specs.get(sha(values))
            if not family:
                log[k]=dict(status="other return")
                continue
            # Require a meaningful scalar projection throughout the outer loop.
            choices=[]
            for j,key in enumerate(keys):
                for p in (key,"max("+key+")"):
                    valid={}
                    for n,seq in enumerate(events):
                        if len(seq)>=3 and all(p in t for t in seq):
                            valid[str(n)]=[t[p] for t in seq]
                    if len(valid)>=len(DOMAIN)//2 and len(set(z[-1] for z in valid.values()))>=2:
                        choices.append((j,-len(valid),p,valid))
            if not choices:
                log[k]=dict(status="no trace",family=family)
                continue
            _,_,name,results=min(choices)
            log[k]=dict(status="ready",family=family,watch=name,events=results)
        except Exception as exc:
            log[k]=dict(status="excluded "+type(exc).__name__)
    save(d/"behavior.json",log,True)
    from collections import Counter
    print(Counter(x['status']for x in log.values()),Counter(x["family"]for x in log.values() if x["status"]=="ready"))


if __name__=="__main__":
    assess(Path(sys.argv[1]).resolve())
