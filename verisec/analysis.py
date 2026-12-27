"""Post-hoc checks, with independent endpoint accounting on the saved traces."""
from collections import Counter
from core import digest,check,read,write
from diagnostic import menu,choose,decode
from score import pair,summarize
from design import CASES

def equivalent(d,e):
    return (d.get("type"),d.get("v"),d.get("exception"))==(e.get("type"),e.get("v"),e.get("exception"))

def inspect(det,obs):
    counts=Counter()
    confirmed=[]
    stable=set()
    stable_alarms=set()
    for k,rec in det.items():
        valid=[]
        for j,side in enumerate(("base","fixed")):
            decision=rec[side]
            alarms=decision["alerts"]
            counts[side]+=bool(alarms)
            assert bool(alarms)==(decision["verdict"]=="alarm")
            for name,r in decision["rules"].items():
                rejected=[loc for loc,v in r.get("checks",{}).items() if v=="fail"] if r["status"]=="active" else []
                assert alarms.get(name,[])==rejected
                if not rejected:
                    continue
                if j==0:
                    other=rec["fixed"]["rules"][name].get("checks",{})
                    if set(other.values())=={"pass"} and set(rejected)<=other.keys():
                        valid.append(name)
                for loc in rejected:
                    family,pos=map(int,loc.split("."))
                    indices=(0,pos) if name=="M" else (pos,)
                    if all(equivalent(obs[k]["base"][family][i],obs[k]["fixed"][family][i]) for i in indices):
                        stable_alarms.add(k)
        if any(equivalent(a,b) for g,h in zip(obs[k]["base"],obs[k]["fixed"]) for a,b in zip(g,h)):
            stable.add(k)
        assert rec["verified"]==valid
        if valid:
            confirmed.append(k)
            if not rec["fixed"]["alerts"]:
                counts["strict"]+=1
    # Stable inputs do not necessarily constitute a stable pair for the chosen relation.
    return dict(raw=counts["base"],fp=counts["fixed"],projects=confirmed,
        strict=counts["strict"],any_stable=sorted(stable),stable_alarms=sorted(stable_alarms))

def summary():
    check("order.lock.json")
    data=read("observations.json")
    obs=data["trials"][0]
    recorded=read("decisions.json")
    scores=read("results.json")["primary"]
    verified={}
    for key,d in recorded.items():
        v=inspect(d,obs)
        assert all(v[f]==scores[key][f] for f in ("raw","fp","projects"))
        verified[key]=v
    def rerun(texts,method="model"):
        d={k:pair(k,obs[k],method,texts[k]) for k in CASES}
        return dict(**summarize(d),extra=inspect(d,obs))
    flipped={}
    for model in read("models.json"):
        original=read("bounded/"+model+".json")["rows"][:10]
        reverse=read("order/"+model+".json")["rows"]
        assert [r["case"] for r in original]==[r["case"] for r in reverse]==list(CASES)
        mapped={}
        both=same_label=same_physical=t1eq=0
        for first,second in zip(original,reverse):
            k=first["case"]
            def choices(r):
                values=[menu(k,t)[choose(r["steps"][t]["scores"])] for t in "PMS"]
                assert r["text"]==decode(*values)
                return values
            _,prior,_=choices(first)
            p,m,s=choices(second)
            if m!="?":
                t1eq+=int(m[0]==1 and "==" in m[1])
                if prior!="?":
                    both+=1
                    same_label+=int(prior[0]==m[0])
                    same_physical+=int(prior[0]==3-m[0])
                m=(3-m[0],m[1])
            mapped[k]=decode(p,m,s)
        flipped[model]=dict(both=both,same_label=same_label,same_physical=same_physical,t1eq=t1eq,
            seconds=sum(t["seconds"] for r in reverse for t in r["steps"].values()),
            changed=rerun(mapped),mapped=mapped)
    simple={}
    for t in (1,2):
        for kind in ("equal","nonnegative"):
            texts={}
            for k in CASES:
                numeric=k in ("cursor","clock","interval","factor","angle","epoch")
                prop="P I a >= 0" if kind=="nonnegative" and numeric else "P ?"
                texts[k]=f"{prop}\nM I T{t} b == a"
            simple[kind+str(t)]=rerun(texts)
    from policies import REVIEW
    # Explicitly do not alter the registered policy. Only the failed line is checked.
    correction="P D (x.endswith('T') and a*60 == int(x[:-1])) or (x.endswith('H') and a == int(x[:-1]))"
    extra=pair("interval",obs["interval"],"model",correction)
    assert recorded["review"]["interval"]["verified"]==[] and extra["verified"]==["P"]
    return dict(verified=verified,reversed=flipped,simple=simple,analyst=dict(invalid=REVIEW["interval"],
                alternative=correction,interval=extra))

if __name__=="__main__":
    import sys
    obj=summary()
    if "--record" in sys.argv:
        write("sensitivity.json",obj)
    else:
        assert digest(obj)==digest(read("sensitivity.json"))
    print("Verified all paired endpoints and counterbalanced tests.")
