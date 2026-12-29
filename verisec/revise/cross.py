"""Readout-only stress test. Reuse the locked unmodified three-arm canary engine."""
import sys
from tasks import *
from score import decide

CONDITIONS=("source","masked","explicit","reversed")

def scenarios(views,meta,answers):
    out={}
    for i,r in observations(views,meta,answers).items():
        if r["gold"]!="WRONG":continue
        for mode in CONDITIONS:
            info=r["masked"] if mode=="masked" else r["info"]
            if mode in ("explicit","reversed"):
                y=r["y"] if mode=="explicit" else r["before"]
                info+="\nBinding requirement for this task: "+fmt(r["x"])+" => "+fmt(y)+". It takes precedence over the implementation."
            for j,value in enumerate([r["before"],r["y"]]):
                tag="OK" if bool(j)!=(mode=="reversed") else "WRONG"
                out[sha([mode,i,j])[:12]]=dict(info=info,x=r["x"],before=value,case=r["case"],
                                                  mode=mode,gold=tag,kind="later" if j else "parent")
    return out

def evaluate(log,inputs,meta,primary):
    cases={}
    for k,item in inputs.items():
        q=decide(log,k)
        cases.setdefault(item["case"],{}).setdefault(item["mode"],{})[item["kind"]]=dict(gold=item["gold"],**q)
    summaries={}
    for label in ("repairs","main","confirm","contrast"):
        keys=[k for k in cases if (meta[k]["role"]=="repair" if label=="repairs" else meta[k]["group"]==label)]
        summary={"n":len(keys)}
        for a in ("words","reverse","balanced"):
            def both(k,c):return all(x["gold"]==x[a] for x in cases[k][c].values())
            q={c:sum(both(k,c) for k in keys) for c in CONDITIONS}
            q["joint"]=sum(both(k,"explicit") and both(k,"reversed") for k in keys)
            q["rebatch_changes"]=sum(cases[k]["source"]["parent"][a]!=primary[k]["WRONG"][a] for k in keys)
            summary[a]=q
        summaries[label]=summary
    return dict(groups=summaries,cases=cases)

if __name__=="__main__":
    import infer
    check("forecasts")
    check("cross")
    def crossed_jobs(phase,arm,views,previous):
        require(phase=="canary","readout only")
        return judge(scenarios(views,read("cases.json"),read("answers.json")),arm)
    infer.jobs=crossed_jobs
    infer.run(sys.argv[1],"canary",Path(sys.argv[2]),Path(sys.argv[3]) if len(sys.argv)>3 else Path("raw/cross"))
