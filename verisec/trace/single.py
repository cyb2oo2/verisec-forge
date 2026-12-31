"""Exploratory reproducibility check after scoring. Only change the batch size."""
from score import *
import infer


def singletons(rows):
    for k in sorted(rows,key=lambda k:(len(rows[k]),k)):
        yield [k]


def refit():
    import numpy as np
    from probe import solve
    q=read("catalog.json")
    n=len(q["order"])
    raw=read("single/Q7.json")
    original=read("raw/Q7.json")
    for name in ("choices","inputs","protocol","layers","width","device","versions"):
        require(raw[name]==original[name],"setup difference "+name)
    gram=(ROOT/"single/Q7.f32").read_bytes()
    require(raw["gram"]==sha(gram),"single gram")
    a=np.frombuffer(gram,dtype="<f4").reshape(2,4,n,n)
    fit=solve({layer:(a[0,i],a[1,i]) for i,layer in enumerate(LAYERS)},q)
    if "--check" in sys.argv:
        from probe import same
        same(fit,read("single/probe.json"))
    else:
        save("single/probe.json",fit,True)


def compare():
    q=read("catalog.json")
    base=read("results.json")["Q7"]
    raw=read("single/Q7.json")
    z=score(raw,read("single/probe.json"),q)
    out={}
    for key in ("free","sequence",PRIMARY,"given_free","given_sequence","numeric_gate","value","first","second","last"):
        def pred(t):
            if key=="value":
                return t[key]
            if key in t["trace"]:
                return t["trace"][key]
            return t["verdict"][key]
        def count(t):
            return (t["timeline"] if key in t["timeline"] else t["values"] if key=="value" else t["paired"])[key]["correct"]
        out[key]=[count(base),count(z),sum(pred(t)!=pred(base["trials"][k]) for k,t in z["trials"].items())]
    return dict(gates=z["gates"],comparison=out,disagreements=z["first_disagreement"],
                contradictions=sum(t["verdict"]["free"]!=int(t["value"]==q["cases"][k]["claim"])
                                   for k,t in z["trials"].items() if t["value"] is not None and t["verdict"]["free"] is not None),
                wall=raw["wall"],peak=raw["peak"])


if __name__=="__main__":
    if "--run" in sys.argv:
        infer.groups=singletons
        infer.run("Q7",Path(sys.argv[sys.argv.index("--run")+1]).resolve(),Path("single"))
    if "--refit" in sys.argv:
        refit()
    result=compare()
    if "--check" in sys.argv:
        require(result==read("single/summary.json"),"unbatched")
    else:
        save("single/summary.json",result)
    print(result)
