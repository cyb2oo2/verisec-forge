"""Replay all scoring offline. With --sources also verify Git, Go, prompt digests and interventions."""
import argparse
from copy import deepcopy
import warnings
from report import *
from split import select,targets,parts,name,split,digest,REVIEW
from language import proposed,status,predict
from score import decide
from infer import jobs

def panel(meta,views,answers):
    require(sha(answers)==read("panel.digest.json")["answers"],"answer integrity")
    require(sha(meta)==read("panel.digest.json")["meta"],"case integrity")
    require(set(meta)==set(answers)=={k for k,v in REVIEW.items() if v[0]!="exception"},"selection")
    frame=read("frame.json")
    earlier=prior()|used()|set(map(norm,read("../clarify/frame.json")["tips"]))
    earlier.update(map(norm,(ROOT/"sources.txt").read_text().split()))
    require(not earlier&set(map(norm,frame["tips"])),"legacy aliases")
    require(len(set(map(norm,frame["tips"])))==len(frame["tips"])==55,"screen")
    require(len(views)==len(meta),"unit count")
    groups=parts(meta)
    changes=0
    for k,p in meta.items():
        key=p["blind"]
        require(frame["tips"][p["repo"]] and key==name(k) and p["c"].startswith(k),"metadata")
        require(p["group"]==groups[k] and [p["role"],p["note"]]==REVIEW[k],"group")
        rows=answers[k]
        require(len(rows)==len({sha(r["x"]) for r in rows}),"duplicate")
        require(all(r["y"]==r["after"] and r["origin"] in ("parent","added") for r in rows),"child")
        old=[r for r in rows if r["origin"]=="parent"]
        added=[r for r in rows if r["origin"]=="added"]
        bad=[r for r in added if r["before"]!=r["y"]]
        require(len(old)>=4 and all(r["y"]==r["before"] for r in old) and bad,"repair")
        require([len(old),len(added),len(bad),0,0]==p["counts"],"counts")
        seed,pool,hold=select(rows)
        require(views[key]["pool"]==pool and views[key]["seed"]==seed,"packet")
        require(views[key]["fn"]==p["fn"] and views[key]["types"]==p["types"],"signature")
        for r in targets(rows):
            require(r["x"] not in [v["x"] for v in seed+pool],"hidden target")
        # Intervene on each later row, and on the response of the held parent.
        for r in added+[hold]:
            z=deepcopy(rows)
            alt=z[rows.index(r)]
            alt.update(before=None,y=None,after=None)
            if r!=hold:alt["x"]=["withheld"]
            require(select(z)[:2]==(seed,pool),"future label reached blind evidence")
            changes+=1
        require(select(old)[:2]==(seed,pool),"future dependence")
    return changes

def record_check(meta,views,answers,logs,full):
    count=matched=0
    for m,sessions in logs.items():
        for phase,z in sessions.items():
            require(z["model"]==m and z["lock"]==check("policy") and z["phase"]==phase.split("/")[-1],"run")
            hist={}
            for arm,rec in z["records"].items():
                if phase=="cross/canary":
                    texts=judge(scenarios(views,meta,answers),arm)
                else:texts=jobs(phase,arm,views,hist)
                require(set(rec)==set(texts),"omitted rows")
                for k,x in rec.items():
                    count+=1
                    if full or phase=="canary":
                        require(x["prompt"]==sha(texts[k]),"prompt "+k)
                        matched+=1
                    require(0<x["tokens_in"]<=1750 and 0<=x["tokens_out"]<=BUDGET[arm],"budget")
                    require(z["batches"][x["batch"]]["arm"]==arm,"batch")
                    if arm=="letters":require(len(x["scores"])==3 and x["tokens_out"]==0,"letter score")
                    else:require(type(x["text"])==str and x["tokens_out"]>0,"generation")
                hist[arm]=rec
            expected=BLIND if phase=="blind" else ("value","nocode",*READOUT) if phase=="judge" else READOUT
            require(tuple(hist)==expected,"incomplete")
    return count,matched

def checks():
    # Never authorize arbitrary programs or pretend malformed outputs are assertions.
    for bad in ("x.__class__", "open(x)", "exec(x)", "x.upper.__call__()", "x**100000",
                "x.zfill(1000000000)", "[n for n in range(999999)]", "lambda a: x"):
        require(predict(bad,[2]) is None,bad)
    require(predict('x.strip().upper() if x else ""',[" a "])=="A","language")
    require(predict('x+"es" if x.endswith("x") else x+"s"',["fox"])=="foxes","branch")
    require(proposed(dict(types="string"),'["a","A"]') is None,"strict scalar")
    require(proposed(dict(types="string"),'[["a"],"A"]')=={"x":["a"],"y":"A"},"arguments")
    for tag in TAGS:
        scores={f"t/{i}":dict(scores=[float(s==tag) for s in order]) for i,order in enumerate(ORDERS)}
        l=dict(letters=scores,words={"t":{"text":tag}},reverse={"t":{"text":tag}})
        q=decide(l,"t")
        require(q["balanced"]==tag and q["unanimous"],"letter inversion")
    for r in scores.values():r["scores"]=[4,2,1]
    require(decide(l,"t")["balanced"]=="UNKNOWN" and not decide(l,"t")["unanimous"],"fixed letter bias")

def upstream(folder,meta,views,answers,logs):
    from panel import collect
    from probes import join
    from format_audit import repeat
    a=collect(folder)
    new,v,y=split(a)
    require(new==meta and y==answers,"upstream mismatch")
    require(digest(meta,v,answers)==read("panel.digest.json"),"commitments")
    require({k:dict(z,code="") for k,z in v.items()}==views,"inputs")
    require(join(folder,v,meta,y,{m:logs[m]["blind"] for m in MODELS})==read("probes.json"),"probes")
    require(repeat(folder,v,meta,y,logs)==read("format.json"),"normalization")
    return v

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--sources",type=Path)
    args=parser.parse_args()
    for lock in ("policy","forecasts","cross","observed","release"):check(lock)
    checks()
    meta,views,answers,logs=load()
    changes=panel(meta,views,answers)
    if args.sources:views=upstream(args.sources,meta,views,answers,logs)
    n,r=record_check(meta,views,answers,logs,bool(args.sources))
    require(summary()==read("results.json"),"metrics")
    print("Verified",len(meta),"cases,",changes,"masking checks,",n,"model records,",r,"prompt digests and all scores.")
    if not args.sources:print("Full historical source and prompt verification requires --sources.")

if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    main()
