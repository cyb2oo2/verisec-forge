"""Offline independent checks. No accelerator, network, NumPy or upstream program required."""
import math
from score import *
from assign import assign,prior_inputs,vectors,distinct,FAMILIES
from spec import specs,value


def design():
    check("protocol")
    p=read("panel.json")
    rows=p["roster"]
    groups=frame()
    raw=read("eligible.json")
    require(p==assign(p["tips"],rows,raw),"panel drift")
    require(set(groups)==set(p["tips"]) and all(p["tips"].values()),"source revisions")
    require(len(rows)==201 and len(raw)==143 and {k for k,m in rows.items() if m["status"]=="eligible"}==set(raw),"screening")
    old=read("../trace/frame.json")
    old_views={old["roster"][k]["view"] for s in old["pairs"]for k in s["units"]}
    traces=read("trajectories.json")
    questions=read("questions.json")
    seen=prior_inputs()
    owners=set()
    shapes=set()
    bins=Counter()
    ref=specs()
    for k,m in rows.items():
        meta={v:t for v,t in m.items() if v not in ("status","contrasts")}
        require(sha(meta)[:15]==k and m["rev"]==p["tips"][m["repo"]],"ledger")
    entries=set()
    for kind,i,text,y in controls():
        k=sha(["control",kind,i])[:16]
        require(questions[k]==dict(digest=sha(text),answer=y,task=kind),"calibration")
        entries.add(k)
    for sel in p["selected"]:
        k,g=sel["unit"],sel["group"]
        m=rows[k]
        require(m["view"] not in old_views and groups[m["repo"]]==g,"old program")
        bins[g,m["family"]]+=1
        shapes.add(m["shape"])
        owners.add(owner(m["repo"]))
        require(len(sel["blocks"])==2 and distinct(*sel["blocks"]),"block dependence")
        for b in sel["blocks"]:
            new=vectors(b)
            require(len(new)==4 and not seen&new,"input overlap")
            seen.update(new)
            require(b["tails"][0][::-1]==b["tails"][1],"permutation")
            require(not m["loop"]["previous"] or b["prefixes"][0][-1]==b["prefixes"][1][-1],"future read")
            trace=traces[b["id"]]
            require(len({trace[v] for v in ("slot","dead","step")})==3,"local names")
            for t in range(2):
                truth=[value(ref,m["family"],x+b["tails"][t])for x in b["prefixes"]]
                require(b["truth"][t]==truth and len(set(truth))==2-t and not set(truth)&set(b["states"]),"return contrast")
                require([s[0] for s in trace["observed"][t]]==b["states"] and
                        all(len(s)==3 for s in trace["observed"][t]),"state trajectory")
            for cell,y in cells(b):
                id_=uid(b,cell)
                item=questions[id_]
                require(dict(item, digest="")==dict(digest="",answer=y,task="code",unit=k,block=b["id"],cell=list(cell),group=g),"entry")
                entries.add(id_)
    require(len(owners)==len(shapes)==32 and bins=={(g,f):4 for g in "AB" for f in FAMILIES},"balance")
    require(len(traces)==64 and len(entries)==len(questions)==len({v["digest"]for v in questions.values()})==2108,"trials")
    print("32 distinct owners and normalized shapes, 256 disjoint inputs, 64 blocks and 2,108 questions.")
    for m in MODELS:
        z=read("tokens/"+m+".json")
        require(z["model"]==m and len(set(z["digits"]))==10 and z["packet"]==read("packet.lock.json")["packet"],"tokens")
        sizes=defaultdict(set)
        require(set(z["prompts"])==entries and len({v[1]for v in z["prompts"].values()})==len(entries),"token IDs")
        for k,v in questions.items():
            if v["task"]=="code":
                t,a,i,j=v["cell"]
                if a in MODES:
                    sizes[v["block"],t,i].add(z["prompts"][k][0])
        require(len(sizes)==256 and all(len(s)==1 for s in sizes.values()),"unmatched lengths")
    print("Three tokenizers, matched length in every six-prompt intervention stratum.")
    return p,questions


def forecasts(q):
    seal=check("protocol")
    check("forecasts")
    for m in MODELS:
        z=read("raw/"+m+".json")
        t=read("tokens/"+m+".json")
        require(all(z[k]==v for k,v in t.items()) and not z["single"] and z["protocol"]==seal,"run")
        require(set(z["answers"])==set(q),"coverage")
        for text,tokens,scores in z["answers"].values():
            require(type(text)==str and 0<len(tokens)<=12 and all(type(i)==int and i>=0 for i in tokens),"free")
            require(len(scores)==10 and all(math.isfinite(v) and v<=0 for v in scores)
                    and sum(math.exp(v)for v in scores)<=1.00001,"likelihoods")
        print(m,"all responses and digit scores present.")


def independent(p,q,log,method,result):
    # Reconstruct active and quiet pair identities directly from question metadata.
    y=readout(log,method)
    for g in "AB":
        cases=defaultdict(dict)
        for k,v in q.items():
            if v.get("group")!=g:
                continue
            t,a,i,j=v["cell"]
            if a in MODES:
                cases[v["unit"],v["block"],i][a,t,j]=k
        counts=Counter()
        units=Counter()
        for (u,b,i),d in cases.items():
            hits=0
            for (arm,t) in product(("live","dead"),range(2)):
                k,r=d[arm,t,0],d[arm,t,1]
                changed=y[k]!=y[r] and y[k] is not None and y[r] is not None
                if changed:
                    units[u]+=(1 if t==0 else -1)*(1 if arm=="live" else -1)
                if arm=="live":
                    hits+=int(y[k]==q[k]["answer"])+int(y[r]==q[r]["answer"])
                    counts[t]+=int(changed)
            counts["all"]+=int(hits==4)
            units[u]+=0
        z=result["groups"][g]
        live=z["arms"]["live"]
        require(live["all4"]==counts["all"] and live["active"]["switch"]==counts[0] and
                live["quiet"]["switch"]==counts[1] and units==z["clusters"],"independent counts")
        require(len(units)==16 and sum(units.values())==z["contrast"],"unit count")
        # Verify the convolution with an explicit enumeration.
        a=[0]
        for n in units.values():
            a=[x+n for x in a]+[x-n for x in a]
        require(len(a)==65536 and sum(abs(x)>=abs(z["contrast"])for x in a)/len(a)==z["tail"],"tail")


if __name__=="__main__":
    p,q=design()
    if "--design" not in sys.argv:
        forecasts(q)
        if "--forecasts" not in sys.argv:
            check("release")
            results=read("results.json")
            require(compute()==results,"score drift")
            for m in MODELS:
                for name,z in results[m].items():
                    independent(p,q,read("raw/"+m+".json"),name,z)
            print("Reproduced every score and independently enumerated both 65,536-sign panels for all readers.")
