"""Offline verifier. Standard-library only. An independent tabulation checks the primary endpoint."""
from score import *
from packet import controls
from design import select


def design():
    check("protocol")
    p=read("panel.json")
    q=read("questions.json")
    groups=frame()
    require(set(groups)==set(p["tips"]) and len(groups)==160 and all(p["tips"].values()),"frame")
    require(len(p["roster"])==461 and sum(r["status"]=="eligible" for r in p["roster"].values())==417,"roster")
    for k,r in p["roster"].items():
        require(sha({a:v for a,v in r.items() if a not in ("status","family")})[:15]==k,"unit")
        require(r["rev"]==p["tips"][r["repo"]],"revision")
    reg=select(p["roster"],groups)
    require(all(p[k]==v for k,v in reg.items()),"allocation")
    used,authors,shapes,keys=set(),set(),set(),set()
    counts=Counter()
    for tag,i,prompt,y in controls():
        k=sha(["control",tag,i])[:16]
        require(q[k]==dict(digest=sha(prompt),task=tag,answer=y),"calibration")
        keys.add(k)
    for sel in p["selected"]:
        k,g=sel["unit"],sel["cohort"]
        r=p["roster"][k]
        require(g==groups[r["repo"]],"cohort")
        authors.add(owner(r["repo"]))
        shapes.add(r["shape"])
        counts[g,r["family"]]+=1
        for b in sel["blocks"]:
            x,z=b["inputs"]
            require(sorted(x)==sorted(z) and [i<0 for i in x]==[i<0 for i in z],"input counts")
            require(len(x)==len(z)==6 and x!=z and not used&{tuple(x),tuple(z)},"input reuse")
            used.update([tuple(x),tuple(z)])
            digits=set(b["answers"]+b["fillers"])
            require(len(digits)==4 and digits<=set(range(10)) and not digits&(set(r["digits"])|set(map(abs,x))),"exposure")
            require(b["answers"]==[reference(r["family"],items)for items in b["inputs"]],"true outputs")
            for side,mask,o in variants(b):
                key=codeid(b,side,mask,o)
                keys.add(key)
                t=dict(answer=b["answers"][side],task="base"if mask=="base"else "cross",unit=k,cohort=g,
                       block=b["id"],side=side,mask=mask,order=o,foil=b["answers"][1-side])
                require({a:v for a,v in q[key].items() if a!="digest"}==t,"query")
    require(counts=={(g,f):4 for g in "AB" for f in p["families"]},"balance")
    require(len(authors)==len(shapes)==32 and len(used)==256,"independence")
    require(keys==set(q) and len({s["digest"] for s in q.values()})==len(q)==2364,"questions")
    for m in MODELS:
        z=read("tokens/"+m+".json")
        sig=z["signatures"]
        require(z["model"]==m and len(set(z["digits"]))==10 and set(sig)==keys,"token IDs")
        require(len({v[1] for v in sig.values()})==len(keys),"distinct chats")
        lens=defaultdict(set)
        for k,t in q.items():
            if t["task"] in ("base","cross"):
                n,_,seen=sig[k]
                lens[t["block"],t["task"]].add(n)
                require(n>0 and n<850 and len(seen)==len(set(seen)),"signature")
                mask="00" if t["mask"]=="base" else t["mask"]
                for a,idx in (("answer",t["side"]),("foil",1-t["side"])):
                    require((t[a] in seen)==(mask[idx]=="1"),"answer location")
        require(all(len(v)==1 for v in lens.values()),"length match")
    print("Verified 32 owners, 256 disjoint inputs, 128 blocks, 2,364 prompts and digit visibility.")
    return p,q


def close(a,b):
    return math.isclose(a,b,abs_tol=1e-5,rel_tol=1e-6)


def forecasts(q):
    check("forecasts")
    for m in MODELS:
        token=read("tokens/"+m+".json")
        digits=token["digits"]
        log=read("raw/"+m+".json")
        require(log["model"]==m and log["protocol"]==check("protocol") and set(log["answers"])==set(q),"run")
        for k,r in log["answers"].items():
            vec,z=r["raw"]
            require(len(vec)==10 and math.isfinite(z) and all(math.isfinite(x)for x in vec),"raw")
            require(r["off"][1][0]==r["generated"][1][0],"first output")
            seen=token["signatures"][k][2]
            for arm in ARMS:
                text,ids,scores,h=r[arm]
                require(type(text)==str and 0<len(ids)<=12 and all(type(i)==int and i>=0 for i in ids),"response")
                require(len(scores)==10 and math.isfinite(h) and sum(math.exp(s-h) for s in scores)<=1.00005,"probabilities")
                if arm!="full":
                    require(scores==vec and close(h,z),"off or generated")
                for j,x in enumerate(vec):
                    expected=(x/1.1 if x>=0 else x*1.1) if arm=="full" and j in seen else x
                    require(close(expected,scores[j]),"penalty transformation")
                if ids[0] in digits:
                    require(scores[digits.index(ids[0])]==max(scores),"greedy rank")
        print(m,"verified openings, repetition scores and answer coverage.")


def independent(m,q,results):
    data=read("raw/"+m+".json")["answers"]
    for g in "AB":
        units=Counter()
        cells=defaultdict(list)
        changes=Counter()
        for k,r in q.items():
            if r["task"]!="cross" or r["cohort"]!=g:
                continue
            sign=1 if r["mask"][r["side"]]=="1" else -1
            correct={}
            for arm in ARMS:
                s=data[k][arm][0].strip()
                hit=re.fullmatch(r"[+-]?[0-9]{1,6}\.?",s)
                n=int(s.rstrip(".")) if hit else None
                correct[arm]=int(n==r["answer"])
                cells[arm,sign].append(correct[arm])
                changes[arm]+=int(n is None)
            units[r["unit"]]+=sign*(correct["full"]-correct["off"])
        z=results[m]["free"]["groups"][g]
        for arm in ARMS:
            d=z["arms"][arm]["total"]
            require(d["invalid"]==changes[arm] and d["target"]==sum(cells[arm,1])-sum(cells[arm,-1]),"count")
            require(len(cells[arm,1])==len(cells[arm,-1])==512,"balanced")
        signed=[0]
        for v in units.values():
            signed=[x+v for x in signed]+[x-v for x in signed]
        e=z["effects"]["full"]
        require(e["owners"]==units and len(signed)==65536 and e["count"]==sum(units.values()),"owners")
        require(e["tail"]==sum(abs(x)>=abs(sum(units.values()))for x in signed)/65536,"reference")


if __name__=="__main__":
    p,q=design()
    if "--design" not in sys.argv:
        forecasts(q)
        if "--forecasts" not in sys.argv:
            check("release")
            x=read("results.json")
            require(x==compute(),"results")
            for m in MODELS:
                independent(m,q,x)
            print("Matched every outcome and independently enumerated both 65,536-sign contrasts.")
            from localize import localize
            check("extra")
            require(localize()==read("scope-results.json"),"scope replay")
            print("Verified paired Q7 localization and both unedited control arms.")
