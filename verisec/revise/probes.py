"""Join the sealed proposals to reviewed upstream versions. Only literal arguments cross into Go."""
from tasks import *
from language import proposed,safe_input,predict
from panel import build,snapshot,execute
import sys

def variants(x):
    # Typed port of clarify's identity plus 12 input edits. Unsupported signature changes defer.
    a=x[0]
    s=isinstance(a,str)
    def first(v):return [v,*x[1:]]
    return [x,[a] if len(x)==1 else None,x,first(a.strip()) if s else x,first(a.lower()) if s else x,
        first(re.sub(r"[-_.\s]+"," ",a).strip()) if s else x,
        first(re.sub(r"[^\x20-\x7e]","",a)) if s else x,
        None if s and re.fullmatch(r"\s*(?:[-+]?\d+(?:\.\d*)?)?\s*",a) else x,
        x if s else None,first(abs(a)) if not s else x,x,
        [a,0,*x[2:]] if len(x)>1 and isinstance(x[1],int) else x,
        [x[1],x[0],*x[2:]] if len(x)>1 and type(a)==type(x[1]) else x]

def mutate(p):
    seed=[r["x"] for r in p["seed"]]
    v=[]
    for x in seed:
        for j,a in enumerate(x):
            opts=[a.swapcase(),a+a," "+a,a[::-1],a[:1],""] if type(a)==str else [-a,a+1,a-1,0,1,2]
            for b in opts:
                y=[*x[:j],b,*x[j+1:]]
                if safe_input(p,y) and y not in seed:v.append(y)
    return min(v,key=lambda z:sha(["mutate-v1",z]))

def classify(p,prop,rows,old,new):
    if not prop:return dict(verdict="no_test")
    x,y=prop["x"],prop["y"]
    a,b=old[sha(x)],new[sha(x)]
    match=next((q for q in rows if x==q["x"]),None)
    if x in [r["x"] for r in p["seed"]]:s="repeat"
    elif y is None:s="no_value"
    elif y==a:s="no_alarm"
    elif match and match["y"]==y and y==b:s="upstream_hit"
    elif match:s="upstream_miss"
    elif y==b:s="unconfirmed_agreement"
    elif a==b:s="disputed_stable"
    else:s="other_miss"
    return dict(verdict=s,x=x,y=y,before=a,after=b,reference=match["line"] if match else None)

def join(d,views,meta,answers,blindlog):
    check("forecasts")
    extra=dict(family={},probes={m:{} for m in MODELS},static={},executions={})
    for k,case in meta.items():
        ident=case["blind"]
        p=views[ident]
        rows=answers[k]
        edits=[variants(r["x"]) for r in rows]
        pool={sha(x):x for vv in edits for x in vv if x is not None}
        props={}
        for m in MODELS:
            log=blindlog[m]["records"]
            tests={a:proposed(p,log[a][ident]["text"]) for a in ("challenge","blindtest")}
            h=log["adaptive"].get(ident,log["seed"][ident])["text"]
            static=mutate(p)
            tests["mutant"]=dict(x=static,y=predict(h,static))
            if tests["challenge"]:
                x=tests["challenge"]["x"]
                tests["coupled"]=dict(x=x,y=predict(h,x))
            else:tests["coupled"]=None
            for v in tests.values():
                if v:pool[sha(v["x"])]=v["x"]
            props[m]=tests
        require(all(safe_input(p,x) for x in pool.values()),"bounds")
        def collect(s,calls):
            code,_,_,_,h=snapshot(d,case,case[s],k)
            require(h==case["hashes"][int(s=="c")]["package"],"Git snapshot changed")
            return dict(zip(calls,execute(build(d,k,code),k,list(calls.values())),strict=True))
        old=collect("b",pool)
        small={sha(v["x"]):v["x"] for tests in props.values() for v in tests.values() if v}
        new=collect("c",small)
        extra["executions"][k]=dict(before=len(pool),after=len(small))
        family=[{sha(r["x"]):old[sha(x)] if x is not None else None for r,x in zip(rows,z)} for z in zip(*edits)]
        extra["family"][k]=list(map(sha,family))
        for m in MODELS:
            extra["probes"][m][k]={a:classify(p,v,rows,old,new) for a,v in props[m].items()}
        extra["static"][k]=dict(mutant=static,reference=any(q["x"]==static and q["before"]!=q["y"] for q in rows))
    return extra

if __name__=="__main__":
    d=Path(sys.argv[1])
    x=join(d,json.loads((d/"blind.json").read_bytes()),read("cases.json"),read("answers.json"),{m:read("raw/blind/"+m+".json") for m in MODELS})
    if "--check" in sys.argv:require(x==read("probes.json"),"probe drift")
    else:
        require(not (ROOT/"probes.json").exists(),"already joined")
        save("probes.json",x)
    print("replayed",len(x["family"]))
