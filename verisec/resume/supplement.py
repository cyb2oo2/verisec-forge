"""Numerical check and post-score paired decoding audit. No changes to primary score.py."""
from score import *
import math


def stability():
    left,right=read("raw/Q7.json"),read("single/Q7.json")
    q=read("questions.json")
    require(all(left[k]==right[k]for k in ("prompts","packet","model","digits","versions","protocol","device")) and
            not left["single"] and right["single"],"single setup")
    out=score(right)
    for reader,v in out.items():
        x=readout(left,reader)
        z=readout(right,reader)
        changes=[k for k,r in q.items() if x[k]!=z[k]]
        v["changes"]=dict(changed=len(changes),recovered=sum(z[k]==q[k]["answer"] for k in changes),
                          lost=sum(x[k]==q[k]["answer"] for k in changes))
    return out


def word(s):
    hit=re.fullmatch(r"(yes|no)[.!]?",s.strip(),re.I|re.ASCII)
    return int(hit[1].lower()=="yes") if hit else None


def prior_grade(d,arm):
    q=read("../trace/catalog.json")
    rows=[v for v in q["cases"].values() if v["split"]=="test"]
    result=Counter()
    for row in rows:
        def get(k):
            return d[row["ids"][k]][arm][0]
        v=word(get("verdict"))
        y=parse(get("value"))
        ok=v is not None and y is not None
        result.update(answers=1,verdict=int(v==row["answer"]),value=int(y==row["result"]),
                      joint=int(v==row["answer"] and y==row["result"]),
                      valid=int(ok),conflict=int(ok and v!=int(y==row["claim"])),
                      first=int(parse(get("first"))==row["states"][0]),
                      second=int(parse(get("second"))==row["states"][1]),
                      last=int(parse(get("last"))==row["states"][-1]))
    return result


def verify_decode(m,study,d,raw):
    prev=study=="trace"
    old=read("../trace/raw/"+m+".json")["free"] if prev else raw["answers"]
    require(set(d)==set(old),"chat IDs")
    digits=raw["digits"]
    counts=Counter()
    for k,r in d.items():
        default,neutral=r["1.1"],r["1.0"]
        tokens=default[1]
        counts["n"]+=1
        counts["replayed"]+=int(default[0]==old[k][0])
        counts["changed_text"]+=int(default[0]!=neutral[0])
        if tokens[0] in digits:
            counts["digit_first"]+=1
            counts["raw_mismatch"]+=int(digits[max(range(10),key=r["logits"].__getitem__)]!=tokens[0])
        for cond in ("1.0","1.1"):
            penalty=float(cond)
            txt,ids,scores=r[cond]
            require(len(scores)==len(r["logits"])==10 and 0<len(ids)<=12 and type(txt)==str,"decode record")
            for i,z in enumerate(r["logits"]):
                expected=z if i not in r["seen"] else z*penalty if z<0 else z/penalty
                require(math.isclose(expected,scores[i],abs_tol=1e-5,rel_tol=1e-6),"digit adjustment")
            if ids[0] in digits:
                require(ids[0]==digits[max(range(10),key=scores.__getitem__)],"greedy digit")
    return counts


def impact(d,q):
    groups=defaultdict(Counter)
    for k,row in q.items():
        if row["task"]!="code":
            continue
        t=d[k]
        a,b=parse(t["1.1"][0]),parse(t["1.0"][0])
        y=row["answer"]
        which="present" if y in t["seen"] else "absent"
        for key in (which,"all"):
            groups[key].update(n=1,native=int(a==y),neutral=int(b==y),
                               recovered=int(a!=y and b==y),lost=int(a==y and b!=y),
                               changed=int(a!=b))
    return dict(groups)


def compute_audit():
    check("decoding")
    results={"single":stability(),"decoding":{}}
    panel,q=read("panel.json"),read("questions.json")
    for m in ("Q7","Q1"):
        matched=read("paired/"+m+".json")
        require(matched["plan"]==check("decoding") and matched["native"]==1.1,"audit settings")
        log=read("raw/"+m+".json")
        r=matched["tasks"]["resume"]["records"]
        earlier=matched["tasks"]["trace"]["records"]
        checks={name:verify_decode(m,name,x["records"],log) for name,x in matched["tasks"].items()}
        details={}
        for arm in ("1.1","1.0"):
            v=grade({k:parse(t[arm][0]) for k,t in r.items()},panel,q)
            details[arm]=dict(current=v,earlier=prior_grade(earlier,arm))
        results["decoding"][m]=dict(arms=details,checks=checks,impact=impact(r,q),wall=matched["wall"])
    return results


if __name__=="__main__":
    result=compute_audit()
    if "--check" in sys.argv:
        require(result==read("audit.json"),"supplement")
    else:
        save("audit.json",result)
    for m,v in result["decoding"].items():
        print(m,v["checks"],v["impact"])
        for name,z in v["arms"].items():
            a=z["current"]
            print(name,z["earlier"],a["checks"],a["gate"],a["replicated"])
            for g in ("A","B","AB"):
                s=a["groups"][g]
                print(g,s["contrast"],s["tail"],s["arms"]["live"]["all4"],s["arms"]["live"]["active"]["switch"],s["arms"]["live"]["quiet"]["switch"])
