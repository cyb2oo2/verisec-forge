"""Post-score, exploratory checks only. No retuned predictions or model calls."""
from collections import Counter, defaultdict
from math import fsum
from common import *


def contrast(cells):
    """Compare the two possible diagonals. Additive row and column terms cancel."""
    require(len(cells)==4 and sum(y for y,x in cells)==2,"2 by 2")
    pos=[x for y,x in cells if y]
    neg=[x for y,x in cells if not y]
    return fsum(pos+[-x for x in neg])/2,min(pos)>max(neg)


def diagnostics():
    q=read("catalog.json")
    rows=q["cases"]
    train=Counter(r["result"] for r in rows.values() if r["split"]=="train")
    mode=train.most_common(1)[0][0]
    targets={k:t for k,t in rows.items() if t["split"]=="test"}
    base=sum(t["result"]==mode for t in targets.values())
    output={"constant":mode,"hits":base,"models":{}}
    for m,z in read("results.json").items():
        raw=read("raw/"+m+".json")
        dec=read("probes/"+m+".json")
        trials=z["trials"]
        vs={}
        for name in ("sequence","three_quarters","text","given_sequence"):
            scores={}
            if name in ("sequence","given_sequence"):
                for k,t in targets.items():
                    a,b=raw["scores"][t["ids"]["given" if name=="given_sequence" else "verdict"]]
                    scores[k]=sum(b)-sum(a)
            else:
                scores=dict(zip(dec["ids"],dec["readers"][name]["scores"],strict=True))
            blocks=defaultdict(list)
            for k,r in targets.items():
                blocks[r["block"]].append((r["answer"],scores[k]))
            pairs=defaultdict(list)
            for k,b in blocks.items():
                pairs[k[:-1]].extend(b)
            require(len(pairs)==12 and all(len(b)==8 for b in pairs.values()),"cluster sanity")
            vals=[contrast(x) for x in blocks.values()]
            sums=[fsum((2*y-1)*p for y,p in bag) for bag in pairs.values()]
            vs[name]=dict(wins=sum(x>0 for x,s in vals),ties=sum(x==0 for x,s in vals),
                          separated=sum(s for x,s in vals),positive_pairs=sum(v>0 for v in sums),
                          tied_pairs=sum(v==0 for v in sums))
        panel={}
        for kind in ("free","sequence","numeric_gate","three_quarters"):
            buckets=Counter()
            for k,t in targets.items():
                u=trials[k]
                value=u["probe_value" if kind=="three_quarters" else "value"]
                v=u["verdict"][kind]
                buckets["yes"]+=int(v==1)
                buckets["both"]+=int(v==t["answer"] and value==t["result"])
                if value is not None and v is not None:
                    buckets["valid"]+=1
                    buckets["contradict"]+=int(v!=int(value==t["claim"]))
            panel[kind]=dict(buckets)
        output["models"][m]=dict(continuous=vs,consistency=panel)
    return output


if __name__=="__main__":
    x=diagnostics()
    if "--check" in sys.argv:
        require(x==read("diagnostics.json"),"diagnostics")
    else:
        save("diagnostics.json",x)
    print("Training mode",x["constant"],"hits",x["hits"])
    for m,v in x["models"].items():
        print(m,v)
