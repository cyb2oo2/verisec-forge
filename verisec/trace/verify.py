"""Offline integrity, behavioral crossing, first-disagreement and optional probe refit checks."""
from collections import Counter
from score import *
from tasks import *
from collect import eligible


def design():
    check("protocol")
    f=read("frame.json")
    q=read("catalog.json")
    tr=read("traces.json")
    require(sha(DOMAIN)==f["domain"] and len(DOMAIN)==1024,"finite panel")
    require(set(list(eligible())[:160])==set(f["tips"]),"source list")
    require(len(f["roster"])==406 and len(f["pairs"])==30,"scope")
    catalog,text=build()
    require(all(q[k]==v for k,v in catalog.items()),"case ledger")
    require(set(text)==set(q["hashes"]) and len(set(q["hashes"].values()))==936,"question coverage")
    require(read("packet.lock.json")["packet"]==q["packet"],"prompt lock")
    for k,v in q["entries"].items():
        if v["group"] in ("copy","arithmetic"):
            require(sha(text[k])==q["hashes"][k],"calibration")
    owners,bodies,seen=set(),set(),set()
    blocks=Counter()
    ref=vectors()
    for pair in f["pairs"]:
        a,b=pair["units"]
        g=pair["split"]
        require(g in FAMILIES and len(pair["blocks"])==2,"pair")
        fam=[]
        for u in (a,b):
            p=f["roster"][u]
            require(p["rev"]==f["tips"][p["repo"]] and p["status"]=="ready","revision")
            require(sha({k:p[k] for k in ("fn","line","canonical","view","repo","rev","file")})[:14]==u,"id")
            require(p["family"] in FAMILIES[g] and p["watch"]==tr[u]["watch"],"split")
            fam.append(p["family"])
            owners.add(owner(p["repo"]))
            bodies.add(p["view"])
            require(len(tr[u]["calls"])==4,"trials")
        require(fam[0]!=fam[1],"different algorithms")
        for bl in pair["blocks"]:
            blocks[g]+=1
            i,j=bl["calls"]
            require(i!=j and sorted(DOMAIN[i])==sorted(DOMAIN[j]),"permutations")
            require(not (seen & {i,j}),"reused inputs")
            seen.update((i,j))
            cells=[[ref[t][h] for h in [i,j]] for t in fam]
            require(cells[0]==cells[1][::-1] and cells[0][0]!=cells[0][1] and bl["claim"] in cells[0],"crossing")
            for u,t in zip(pair["units"],fam):
                for h in (i,j):
                    z=tr[u]["calls"][str(h)]
                    require(z["result"]==ref[t][h] and len(z["states"])>=3 and
                            all(type(i)==int and 0<=i<10 for i in z["states"]),"trace")
    require(len(owners)==len(bodies)==len(tr)==60 and blocks=={"test":24,"train":36},"overlap")
    require(not set(FAMILIES["train"]) & set(FAMILIES["test"]),"families")
    require({v["family"] for v in q["cases"].values()}==set(sum(FAMILIES.values(),())),"families absent")
    require(Counter(x["group"] for x in q["entries"].values())=={"test":576,"train":288,"copy":24,"arithmetic":48},"tasks")
    print("60 owners, 12 disjoint families, 60 crossed blocks, 240 calls and 936 questions checked.")
    return q


def recordings(catalog):
    check("forecasts")
    entries=catalog["entries"]
    for m in MODELS:
        r=read("raw/"+m+".json")
        require(r["protocol"]==check("protocol") and r["model"]==m,"protocol")
        require(set(r["inputs"])==set(entries)==set(r["free"]),"response coverage")
        require(all(0<n<=12 and type(text)==str for text,n in r["free"].values()),"generation")
        require(set(r["scores"])=={k for k,v in entries.items() if v["task"] in ("verdict","given")},"likelihood keys")
        require(all(len(v)==2 and all(len(x)==3 and all(math.isfinite(t) and t<=0 for t in x) for x in v)
                    for v in r["scores"].values()),"likelihoods")
        require(len(set(x[1] for x in r["inputs"].values()))==936,"distinct token sequences")
        require([r["times"][p]["rows"] for p in ("hidden","open","sequence")]==[480,936,744],"passes")
        data=(ROOT/"raw"/(m+".f32")).read_bytes()
        require(sha(data)==r["gram"] and len(data)==8*240*240*4,"feature artifact")
        print(m,"layers",r["layers"],"all three paths intact.")


def refit(catalog):
    import numpy as np
    import copy
    from probe import fit,same,solve
    n=len(catalog["order"])
    text=np.frombuffer((ROOT/"text.f32").read_bytes(),dtype="<f4").reshape(n,n)
    # Deliberately drop all target labels, traces and family tags and refit from scratch.
    blind={"order":catalog["order"],"cases":{k:({"split":"test"} if v["split"]=="test" else v)
           for k,v in catalog["cases"].items()}}
    for m in MODELS:
        a=np.frombuffer((ROOT/"raw"/(m+".f32")).read_bytes(),dtype="<f4").reshape(2,4,n,n)
        grams={label:(a[0,i],a[1,i]) for i,label in enumerate(LAYERS)}
        grams["text"]=(text,None)
        published=read("probes/"+m+".json")
        same(fit(m),copy.deepcopy(published))
        same(solve(grams,blind),published)
        print(m,"probes and 512 training sign controls reproduced without target labels.")


def full(q):
    check("release")
    data=compute()
    require(data==read("results.json"),"outcomes")
    pick=[k for k in q["order"] if q["cases"][k]["split"]=="test"]
    for m,z in data.items():
        r=read("probes/"+m+".json")
        require(pick==r["ids"],"test IDs")
        require(set(r["readers"])==set(LAYERS)|{"text"},"depths")
        require(z["paired"]["always_yes"]["correct"]==48 and z["paired"]["always_yes"]["all4"]==0,"control")
        require(sum(z["first_disagreement"].values())==96,"first disagreement")
        require(z["last_equals_result"]==94 and z["values"]["seen_only"]["n"]==88,"conditional denominators")
        for a,d in z["paired"].items():
            byblock=defaultdict(list)
            c=0
            for k in pick:
                info=q["cases"][k]
                t=z["trials"][k]
                ok=t["verdict"][a]==int(info["result"]==info["claim"])
                byblock[info["block"]].append(ok)
                c+=ok
            require(c==d["correct"] and sum(map(all,byblock.values()))==d["all4"],"independent crossing check")
    print("Blind scores, crossovers, timing and calibration gates reproduced.")


if __name__=="__main__":
    catalog=design()
    if "--design" not in sys.argv:
        recordings(catalog)
        if "--forecasts" not in sys.argv:
            full(catalog)
            if "--refit" in sys.argv:
                refit(catalog)
