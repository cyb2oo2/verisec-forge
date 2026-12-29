"""Offline reproducibility, invariants, owner checks, blinding and optional full prompt verification."""
import sys
import warnings
from collections import Counter
from score import *
from infer import prompts,packet

def panel():
    screen=read("screen.json")
    frame=read("frame.json")
    owners=set()
    bodies=[]
    primary=screen["primary"]
    supplement=screen["extra"]
    require(set(primary)==set((ROOT/"sources.txt").read_text().split()),"primary")
    require(set(supplement)==set((ROOT/"supplement.txt").read_text().split()),"extra")
    require(not set(map(norm,[*primary,*supplement]))&forbidden(),"earlier project alias")
    require(not set(map(owner,primary))&set(map(owner,supplement)),"owner split")
    require(len(primary)==176 and len(supplement)==135,"screen sizes")
    require(Counter(p["role"] for p in frame.values())=={"message fix":3,"inferred":2,"current":12,"equivalent":12},"roster")
    for k,p in frame.items():
        repo=p["repo"]
        require(owner(repo) not in owners and k==ident(p),"owner or id")
        owners.add(owner(repo))
        require(repo in primary or repo in supplement,"record")
        want=repo in primary and int(sha(owner(repo))[:8],16)%4==0
        require(want==(p["role"]=="current"),"split")
        require((p["role"]=="current")==("c" not in p),"history")
        bodies.append(p["parent"])
        if want:
            require(p["b"]==primary[repo] and p["group"]=="current","tip")
        else:
            require(p["c"]!=p["b"] and p["child"]!=p["parent"] and sha(p["title"])==p["subject"],"change")
            bodies.append(p["child"])
    require(len(set(bodies))==len(bodies),"exact body clone")
    for labels in [("message fix","inferred"),("equivalent",)]:
        group=sorted([p for p in frame.values() if p["role"] in labels],key=lambda p:rank(p["repo"]))
        require(all(p["group"]==("main" if j%2 else "confirm") for j,p in enumerate(group)),"assignment")
    return frame

def logs(frame,views):
    total=verified=0
    for m in MODELS:
        z=read("raw/"+m+".json")
        require(z["model"]==m and z["protocol"]==check("protocol"),"logs")
        require(set(z["search"])==set(frame),"participants")
        bins=Counter()
        def inspect(row,arm,txt):
            nonlocal total,verified
            total+=1
            b=z["batches"][row["batch"]]
            bins[row["batch"]]+=1
            require(b["group"]==arm and 0<row["n"]<=b["width"]<=1400 and 0<row["generated"]<=b["out"],"batch")
            if txt is not None:
                require(row["prompt"]==sha(txt),"prompt")
                verified+=1
            return b["width"]
        for arm in ("free","rule","revise"):
            data=z[arm]
            wanted=frame.keys() if arm!="revise" else [k for k in frame if not gate(z["rule"][k]["text"])["admit"]]
            require(set(data)==set(wanted),"missing arm")
            texts=prompts(views,z,arm) if views else {}
            for k,row in data.items():
                inspect(row,arm,texts.get(k))
                require(row["generated"]<=(64 if arm=="free" else 112),"token cap")
        for k,p in frame.items():
            require(set(z["search"][k])==set(ARMS),"arms")
            def candidates(v):
                return fixed(k,v)
            forced=candidates(views[k]) if views else None
            widths=[set() for _ in range(ROUNDS)]
            for a,rows in z["search"][k].items():
                require(len(rows)==ROUNDS,"slots")
                xs=[]
                for j,r in enumerate(rows):
                    w=inspect(r,"matched",search(views[k],a,xs) if views else None)
                    widths[j].add(w)
                    x,y,c=validate_wire(r["wire"],forced[a][j] if forced and a in OUTSIDE else None)
                    require(r["generated"]==WIDTH and r["forced"]==(len(x)+1 if a in OUTSIDE else 0),"typed slots")
                    xs.append(x)
                if a in OUTSIDE:
                    require(len(set(map(tuple,xs)))==4,"duplicates")
                    if m!=MODELS[0]:
                        require(xs==controls[k,a],"selector drift")
                    else:controls[k,a]=xs
            require(all(len(w)==1 for w in widths),"pairwise compute")
        require(len(bins)==len(z["batches"]) and all(bins[i]==b["rows"] and b["seconds"]>0 for i,b in enumerate(z["batches"])),"batch integrity")
        costs(z)
    return total,verified

def invariants():
    require(len(DOMAIN)==360 and len(set(map(tuple,DOMAIN)))==360,"domain")
    for x in DOMAIN:
        y=oracle(x)
        require(y==sorted(x) and valid(x,y) and not violations(x,y),"oracle")
        require(not valid(x,y+[0]) and "M" in violations(x,y+[0]),"counts")
        if min(x)!=max(x):require(violations(x,y[::-1])=="O","order")
        for c in ("O","M","B","?"):
            s=(dec(x)+"/"+dec(y)+"/"+c).ljust(WIDTH,"/")
            require(validate_wire(s)==validate_wire(s,x)==(x,y,c),"format")
    require(gate("sorted(x)")["admit"] and not gate("x")["admit"] and not gate("open(x)")["admit"],"gate")
    require(free('[[2,0],[0,2],"O"]')==([2,0],[0,2],"O") and free('[2,"O"]') is None,"json")
    require(exact_random(0,4)==0 and exact_random(360,1)==1,"random")
    z=[oracle(x) for x in DOMAIN]
    z[DOMAIN.index([2,0])]=[2,0]
    for pred,clause,expected in [([0,2],"O",True),([0,2],"B",True),([0,2],"M",False),([0,2],"?",False),([0,1],"O",False)]:
        require(judge(([2,0],pred,clause),z)["report"]==expected,"evidence")
    wires=[{"wire":s.ljust(WIDTH,"/")} for s in ["00/00/B","00/00/B","20/20/O","20/02/O"]]
    q=sequence(wires,z)
    require(q["first"]==3 and q["used"]==2 and not q["report"],"first hit only")

def outcomes(frame):
    from diagnose import compute
    from followup import validate
    from witness import evidence
    par,pairs=read("returns.json"),read("pairs.json")
    require(set(frame)==set(par) and set(pairs)=={k for k,p in frame.items() if "c" in p},"outcome keys")
    require(sha(pairs)==read("screen.json")["past"],"earlier historical replay")
    for k,(b,c) in pairs.items():
        require(b==par[k] and len(b)==len(c)==len(DOMAIN) and None not in b and None not in c,"normal")
        require(c==[sorted(x) for x in DOMAIN],"child")
        require((b==c)==(frame[k]["role"]=="equivalent"),"classification")
    results=all_scores()
    require(results==read("results.json"),"score mismatch")
    for v in results.values():
        require(all(not z["verified_fp"] for z in v["groups"]["history"]["arms"].values()),"verified FP")
    require(compute()==read("diagnostics.json"),"readout and transfer")
    validate(read("followup.json"))
    appendix=read("appendix.json")
    require(set(appendix["tests"])=={k for k,p in frame.items() if p["role"]=="message fix"},"test owners")
    require(par[appendix["excluded"]["case"]]=="compile","missing unit")
    require(appendix["excluded"]["returns"]==sha([sorted(x) for x in DOMAIN]),"sensitivity")
    timing=read("execution.json")
    require(set(timing["static"])==set(frame) and len(timing["direct"])==45,"cost")
    for k,out in par.items():
        if k==appendix["excluded"]["case"]:continue
        require(len(out)==len(DOMAIN),"return coverage")
        for x,y in zip(DOMAIN,out):
            proof=evidence(x,y)
            require(proof["violated"] in ("","O"),"unexpected multiplicity")
    for m in MODELS:
        hist=results[m]["groups"]["history"]
        for a,v in hist["arms"].items():
            # Rebuild first hits directly from the frozen proposals, independent of sequence().
            log=read("raw/"+m+".json")["search"]
            counts=[0]*ROUNDS
            for k,(old,new) in pairs.items():
                flags=[old[DOMAIN.index(validate_wire(r["wire"])[0])]!=sorted(validate_wire(r["wire"])[0])
                       for r in log[k][a]]
                for i in range(ROUNDS):counts[i]+=any(flags[:i+1])
            require(counts==v["curve"],"independent first-hit curve")

controls={}
def main():
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("--packet",type=Path)
    parser.add_argument("--sealed-only",action="store_true")
    args=parser.parse_args()
    for lock in ("protocol","forecasts"):check(lock)
    frame=panel()
    invariants()
    n,q=logs(frame,packet(args.packet) if args.packet else None)
    print(len(frame),"owners,",n,"records,",q,"prompts rehashed,",len(DOMAIN),"inputs and all channel budgets verified.")
    if not args.sealed_only:
        check("release")
        outcomes(frame)
        print("Historical, held-out and current scores recomputed.")
    if not args.packet:print("Use --packet with rebuilt source views to recheck prompts and static choices.")

if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    main()
