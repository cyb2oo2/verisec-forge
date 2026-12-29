"""Post-hoc lossless transport audit. Does not alter the locked parser or completed runs."""
import sys
from copy import deepcopy
from tasks import *
from language import proposed,plain,strict_json
from probes import classify
from score import canary,judged,decision_summary

def clean(text):
    return text.rstrip().removesuffix("<|EOT|>").rstrip()

def reparse(packet,text):
    text=plain(clean(text))
    if proposed(packet,text):return proposed(packet,text)
    try:
        if text.count("=>")==1:
            left,right=text.split("=>")
            args,y=strict_json(left),strict_json(right)
        else:
            a=strict_json(text)
            require(type(a)==list and len(a)==2 and len(packet["types"].split())==1,"unary")
            args,y=[a[0]],a[1]
        require(y!="?","no answer")
        return proposed(packet,fmt([args,y]))
    except Exception:return None

def labels(log):
    z=deepcopy(log)
    for arm in ("words","reverse"):
        for v in z[arm].values():v["text"]=clean(v["text"])
    return z

def repeat(d,views,meta,answers,logs):
    from panel import build,snapshot,execute
    extra={m:{} for m in MODELS}
    for k,p in meta.items():
        i=p["blind"]
        v=views[i]
        props={m:{a:reparse(v,logs[m]["blind"]["records"][a][i]["text"])
                  for a in ("challenge","blindtest")} for m in MODELS}
        calls={sha(v["x"]):v["x"] for x in props.values() for v in x.values() if v}
        def run(s):
            if not calls:return {}
            src=snapshot(d,p,p[s],k)[0]
            return dict(zip(calls,execute(build(d,k,src),k,list(calls.values())),strict=True))
        old,new=run("b"),run("c")
        for m in MODELS:
            extra[m][k]={a:classify(v,t,answers[k],old,new) for a,t in props[m].items()}
    return extra

def audit(views,meta,answers,logs,extra):
    obs=observations(views,meta,answers)
    out={}
    for m in MODELS:
        z=judged(labels(logs[m]["judge"]["records"]),obs)
        calib=canary(labels(logs[m]["canary"]["records"]))
        repairs={k:x for k,x in z.items() if meta[k]["role"]=="repair"}
        for k,p in meta.items():
            for arm in ("challenge","blindtest"):
                r=extra[m][k][arm]
                v=reparse(views[p["blind"]],logs[m]["blind"]["records"][arm][p["blind"]]["text"])
                if v:
                    require(v["x"]==r["x"] and v["y"]==r["y"],"different normalization")
                    actual=next((t for t in answers[k] if t["x"]==v["x"]),None)
                    if actual:require((r["before"],r["after"])==(actual["before"],actual["after"]),"historical mismatch")
                else:require(r["verdict"]=="no_test","missing test")
        out[m]=dict(canary=calib["arms"],decisions=decision_summary(repairs))
    return out

if __name__=="__main__":
    from report import load
    d=Path(sys.argv[1])
    meta,views,answers,logs=load()
    out=repeat(d,views,meta,answers,logs)
    if "--check" in sys.argv:require(out==read("format.json"),"drift")
    else:
        require(not (ROOT/"format.json").exists(),"repeat")
        save("format.json",out)
    print("Exploratory transport normalization completed.")
