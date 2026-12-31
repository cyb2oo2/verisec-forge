"""Score the exploratory decoder intervention without the model, tokenizer or sources."""
from score import *


def localize():
    check("protocol")
    check("forecasts")
    pin=check("scope")
    log=read("raw/scope.json")
    require(log["model"]=="Q7" and log["scope"]==pin,"scope")
    q=read("questions.json")
    p=read("panel.json")
    orig=read("raw/Q7.json")["answers"]
    raw=log["answers"]
    require(set(raw)==set(orig)==set(q),"coverage")
    blocks={b["id"]:b for s in p["selected"]for b in s["blocks"]}
    tok=read("tokens/Q7.json")
    unmarked=0
    for k,r in raw.items():
        t=q[k]
        require(r["raw"]==orig[k]["raw"],"paired logits")
        selected=slots(blocks[t["block"]],t["mask"],t["order"])if t["task"]=="cross" else []
        if not selected:
            unmarked+=1
        for arm,base in (("slots","generated"),("rest","full")):
            text,ids,scores,h=r[arm]
            require(type(text)==str and 0<len(ids)<=12 and math.isfinite(h),"output")
            require(len(scores)==10 and sum(math.exp(v-h)for v in scores)<=1.00005,"digit mass")
            if not selected:
                require(r[arm]==orig[k][base],"unmarked control")
            for j in range(10):
                endpoint="full" if (j in selected)==(arm=="slots") else "generated"
                require(scores[j]==orig[k][endpoint][2][j],"selected score")
            if ids[0] in tok["digits"]:
                require(scores[tok["digits"].index(ids[0])]==max(scores),"greedy")
    require(unmarked==316,"controls")
    pred={a:readings(orig if a in ARMS else raw,a,"free") for a in ("generated","slots","rest","full")}
    result=dict(unchanged_controls=unmarked,wall=log["wall"],times=log["times"],peak=log["peak"],
                calibration={a:quality(v,q)for a,v in pred.items()},groups={})
    for g in ("A","B","AB"):
        rows=[s for s in p["selected"]if s["cohort"] in g]
        arms={a:tally(v,rows)for a,v in pred.items()}
        changes={a:{ref:compare(pred[ref],pred[a],rows) for ref in ("generated","full")} for a in ("slots","rest")}
        effects={}
        for start,end in (("generated","slots"),("rest","full"),("generated","rest"),("slots","full")):
            effects[start+"->"+end]=arms[end]["total"]["target"]-arms[start]["total"]["target"]
        result["groups"][g]=dict(arms=arms,changes=changes,effects=effects,n=arms["full"]["total"]["n"]//2)
    return result


if __name__=="__main__":
    res=localize()
    if "--check" in sys.argv:
        require(res==read("scope-results.json"),"scope results drift")
    else:
        save("scope-results.json",res)
    print("Control pairs per arm",res["unchanged_controls"],"seconds",res["wall"],res["times"])
    for name,z in res["groups"].items():
        print(name,z["n"],z["effects"])
        for a,r in z["arms"].items():
            print(a,r["total"],r["semantic"]["both"],r["target"]["flip"])
