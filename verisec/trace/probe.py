"""Predeclared linear probes. No test response is an input to the solver."""
import re
from collections import Counter
from common import *

LAYERS=("quarter","half","three_quarters","last")
PRIMARY="three_quarters"
REPEATS=512


def lexical(catalog, views):
    """A fixed text-only baseline with source/input interactions and no project names."""
    import numpy as np
    cases=catalog["cases"]
    from domain import DOMAIN
    def features(source, x):
        words=re.findall(r"\w+|[^\w\s]",source)
        grams=Counter(tuple(words[j:j+n]) for n in (1,2,3) for j in range(len(words)-n+1))
        for i,c in enumerate(x):
            grams[("position",i,c)]+=1
        return grams
    def matrix(use_source):
        records=[]
        for k in catalog["order"]:
            item=cases[k]
            s=views[item["unit"]] if use_source else ""
            x=[] if use_source else list(DOMAIN[item["index"]])+[item["claim"]]
            records.append(features(s,x))
        keys=sorted(set().union(*records),key=repr)
        m=np.asarray([[r[key] for key in keys] for r in records],dtype=np.float64)
        m/=np.linalg.norm(m,axis=1,keepdims=True)
        return m@m.T
    return (matrix(True)*matrix(False)).astype("<f4").tobytes()


def solve(gram,catalog):
    import numpy as np
    cases=catalog["cases"]
    order=catalog["order"]
    fit=[i for i,k in enumerate(order) if cases[k]["split"]=="train"]
    test=[i for i,k in enumerate(order) if cases[k]["split"]=="test"]
    train=[cases[order[i]] for i in fit]
    # Anchor and scale only with training examples. Rows are unit vectors in the original space.
    def decoder(K):
        require(np.isfinite(K).all() and np.allclose(K.diagonal(),1,atol=1e-5) and np.allclose(K,K.T),"cosines")
        X=K[np.ix_(fit,fit)].astype(np.float64)
        Z=K[np.ix_(test,fit)].astype(np.float64)
        Xc=X-X.mean(0)-X.mean(1,keepdims=True)+X.mean()
        Zc=Z-X.mean(0)-Z.mean(1,keepdims=True)+X.mean()
        scale=Xc.trace()/len(fit)
        require(scale>0,"empty geometry")
        # Dual ridge with penalty 1 on mean-square-norm standardized representations.
        return np.linalg.solve(Xc+np.eye(len(Xc))*scale,Zc.T).T
    def regression(A,y):
        return A@(y-y.mean(0))+y.mean(0)
    verdict=np.array([2*r["answer"]-1 for r in train],dtype=np.float64)
    classes=sorted(set(r["result"] for r in train))
    labels=np.array([[r["result"]==d for d in classes] for r in train],dtype=np.float64)
    flips=np.array([[1 if int(sha(["null",i,r["pair"]])[:8],16)%2 else -1
                      for i in range(REPEATS)] for r in train])
    answer={}
    for layer, (kv,kn) in gram.items():
        a=decoder(kv)
        margins=regression(a,verdict)
        entry=dict(binary=(margins>=0).astype(int).tolist(),scores=margins.tolist())
        if layer==PRIMARY:
            placebo=regression(a,flips*verdict[:,None])
            entry["null"]=["".join("1" if s>=0 else "0" for s in p) for p in placebo.T]
        if kn is not None:
            r=regression(decoder(kn),labels)
            entry["number"]=[classes[z] for z in r.argmax(1)]
        answer[layer]=entry
    return dict(ids=[order[i] for i in test],train_values=classes,readers=answer)


def fit(model):
    import numpy as np
    catalog=read("catalog.json")
    n=len(catalog["order"])
    text=np.frombuffer((ROOT/"text.f32").read_bytes(),dtype="<f4").reshape(n,n)
    a=np.frombuffer((ROOT/"raw"/(model+".f32")).read_bytes(),dtype="<f4").reshape(2,4,n,n)
    grams={name:(a[0,i],a[1,i]) for i,name in enumerate(LAYERS)}
    grams["text"]=(text,None)
    return solve(grams,catalog)


def same(a,b):
    import numpy as np
    for k,row in a["readers"].items():
        require(np.allclose(row.pop("scores"),b["readers"][k].pop("scores"),atol=1e-7),"margin drift")
    require(a==b,"verdict drift")


if __name__=="__main__":
    if "--lexical" in sys.argv:
        views=read(Path(sys.argv[2]).resolve()/"views.json")
        require(sha(views)==read("frame.json")["views"],"views")
        raw=lexical(read("catalog.json"),views)
        with (ROOT/"text.f32").open("xb") as f:
            f.write(raw)
        print("Text kernel",sha(raw))
    else:
        check("protocol")
        check("forecasts")
        for m in MODELS:
            result=fit(m)
            path="probes/"+m+".json"
            if "--check" in sys.argv:
                same(result,read(path))
            else:
                save(path,result,True)
            print(m,len(result["ids"]),"held-out predictions")
