"""Project is the unit. Invalid and refused predictions never count as hits."""
from tasks import *
from language import value,proposed,status
from split import targets
from collections import Counter

def ratio(n,d):
    return None if d==0 else n/d

def outcome(z,r):
    return dict(pred=z,hit=z==r["y"],alarm=z is not None and z!=r["before"])

def predictions(outputs,rows,p):
    repair,control=targets(rows)
    false=[r for r in rows if r["before"]!=r["y"]]
    stable=[r for r in rows if r["before"]==r["y"]]
    hold=[r for r in stable if r["x"] not in [t["x"] for t in [*p["seed"],*p["pool"]]]]
    match=lambda r:outputs[sha(r["x"])]==r["y"]
    alarm=lambda r:outputs[sha(r["x"])] is not None and outputs[sha(r["x"])]!=r["before"]
    exact=sum(map(match,false))
    return dict(pos=outcome(outputs[sha(repair["x"])],repair),neg=outcome(outputs[sha(control["x"])],control),
        wrong=len(false),recovered=exact,stable=len(stable),retained=sum(map(match,stable)),
        unseen=len(hold),preserved=sum(map(match,hold)),fa=sum(map(alarm,hold)),
        complete=exact==len(false) and all(map(match,stable)),
        paired=match(repair) and match(control),any_correct=exact>0,
        gated=all(map(match,stable)) and exact>0,
        seed_ok=all(map(match,p["seed"])),behavior=sha(outputs))

def distance(a,b):
    s,t=fmt(a),fmt(b)
    line=list(range(len(t)+1))
    for i,x in enumerate(s,1):
        nxt=[i]
        for j,y in enumerate(t,1):nxt.append(min(nxt[-1]+1,line[j]+1,line[j-1]+int(x!=y)))
        line=nxt
    return line[-1]

def program_case(log,p,ident,rows,legacy):
    def text(a):
        return log[a].get(ident,log["seed"][ident])["text"]
    h=text("seed")
    ix=selected(p,h,text("choose"))
    pool=p["pool"]
    pick=ix["adaptive"]
    q=dict(ix,random=ratio(len(ix["errors"]),len(pool)),size=len(pool),
           executable=status(h,len(p["types"].split()))=="program",
           mismatches=[i for i,t in enumerate(pool) if predict(h,t["x"]) is not None and predict(h,t["x"])!=t["y"]])
    programs={}
    for a in ("masked","seed","fixed","adaptive","refute","nearest","identity","parent"):
        def get(r):
            x=r["x"]
            if a=="parent":return r["before"]
            if a=="identity":return x[0]
            if a=="nearest":return min(p["seed"],key=lambda z:distance(z["x"],x))["y"]
            return predict(text(a),x)
        outputs={sha(r["x"]):get(r) for r in rows}
        sc=predictions(outputs,rows,p)
        if a not in ("nearest","identity","parent"):
            sc.update(status=status(text(a),len(p["types"].split())),
                outside=all(z is not None for z in outputs.values()) and sha(outputs) not in legacy,
                valid=sum(z is not None for z in outputs.values()))
        if a in ("adaptive","fixed","refute"):
            i=ix[a]
            sc["feedback"]=None if i is None else i in ix["errors"]
            sc["resolved"]=i is not None and outputs[sha(pool[i]["x"])]==pool[i]["y"] and sc["feedback"]
            sc["changed"]=sc["behavior"]!=programs["seed"]["behavior"]
            sc["broke"]=sum(predict(h,r["x"])==r["y"] and outputs[sha(r["x"])]!=r["y"] for r in rows if r["before"]==r["y"])
        programs[a]=sc
    return dict(query=q,arms=programs)

def blind_summary(cases):
    out={}
    for arm in next(iter(cases.values()))["arms"]:
        z=[p["arms"][arm] for p in cases.values()]
        fields="wrong recovered stable retained unseen preserved fa complete paired any_correct gated seed_ok outside resolved changed broke feedback".split()
        out[arm]={f:sum(q.get(f) or 0 for q in z) for f in fields if f in z[0]}
        out[arm].update(regression=sum(q["pos"]["hit"] for q in z),stable_call=sum(q["neg"]["hit"] for q in z),
            false_alarm=sum(q["neg"]["alarm"] for q in z),alerts=sum(q["pos"]["alarm"] for q in z),
            parse=dict(Counter(q.get("status","baseline") for q in z)))
    q=[v["query"] for v in cases.values()]
    return dict(n=len(q),arms=out,violations=sum(bool(x["errors"]) for x in q),
        wrong_values=sum(bool(x["mismatches"]) for x in q),usable_choice=sum(x["adaptive"] is not None for x in q),
        random_expected=sum(x["random"] for x in q))

def decide(log,k):
    def word(a):
        s=plain(log[a][k]["text"]).upper()
        return s if s in TAGS else "INVALID"
    def win(d):
        top=max(d.values())
        tags=[k for k,v in d.items() if v==top]
        return tags[0] if len(tags)==1 else "UNKNOWN"
    z=[dict(zip(o,log["letters"][k+"/"+str(i)]["scores"],strict=True)) for i,o in enumerate(ORDERS)]
    votes=[win(d) for d in z]
    mean={t:sum(v[t] for v in z)/len(z) for t in TAGS}
    out=dict(words=word("words"),reverse=word("reverse"),balanced=win(mean),votes=votes,
             unanimous=len(set(votes))==1,stable=word("words")==word("reverse"),mean=mean)
    return out

def canary(log):
    z={k:dict(gold=r["gold"],**decide(log,k)) for k,r in synthetic().items()}
    metrics={}
    for arm in ("words","reverse","balanced"):
        per={t:sum(v["gold"]==v[arm]==t for v in z.values()) for t in TAGS}
        metrics[arm]=dict(recall_counts=per,total=sum(per.values()),gate=min(per.values())>=6,
            distribution=dict(Counter(r[arm] for r in z.values())))
    return dict(n=len(z),arms=metrics,agreement=sum(r["stable"] for r in z.values()),
            unanimous=sum(r["unanimous"] for r in z.values()),records=z)

def judged(log,rows):
    out={}
    for k,r in rows.items():
        q=decide(log,k)
        for a in ("value","nocode"):
            y=value(log[a][k]["text"])
            q[a+"_prediction"]=y
            q[a+"_exact"]=y==r["y"]
            q[a]="UNKNOWN" if y is None else "OK" if y==r["before"] else "WRONG"
        out.setdefault(r["case"],{})[r["gold"]]=q
    return out

def decision_summary(cases):
    pos=[q["WRONG"] for q in cases.values()]
    neg=[q["OK"] for q in cases.values()]
    ans={}
    for a in ("words","reverse","balanced","value","nocode"):
        ans[a]=dict(tp=sum(q[a]=="WRONG" for q in pos),fp=sum(q[a]=="WRONG" for q in neg),
            tn=sum(q[a]=="OK" for q in neg),paired=sum(p[a]=="WRONG" and n[a]=="OK" for p,n in zip(pos,neg)),
            withheld=sum(q[a] in ("UNKNOWN","INVALID") for q in pos+neg),
            distribution=dict(Counter(q[a] for q in pos+neg)))
        if a in ("value","nocode"):
            ans[a].update(corrected=sum(q[a+"_exact"] for q in pos),preserved=sum(q[a+"_exact"] for q in neg))
    return dict(n=len(pos),arms=ans,agreement=sum(q["stable"] for q in pos+neg),
                unanimous=sum(q["unanimous"] for q in pos+neg))

def probe_summary(probes):
    return {a:dict(Counter(p[a]["verdict"] for p in probes.values())) for a in next(iter(probes.values()))}

def grade(meta,views,answers,raw,extra):
    scores={}
    groups={"repairs":("confirm","main"),"confirm":("confirm",),"main":("main",),"contrast":("contrast",)}
    for m in MODELS:
        logs={s:raw[m][s]["records"] for s in ("blind","canary","judge")}
        cases={}
        for k,v in meta.items():
            i=v["blind"]
            cases[k]=program_case(logs["blind"],views[i],i,answers[k],extra["family"][k])
        direct=judged(logs["judge"],observations(views,meta,answers))
        probes=extra["probes"][m]
        scores[m]=dict(calibration=canary(logs["canary"]),contracts=cases,judgments=direct,groups={})
        for name,labels in groups.items():
            def subset(data):return {k:v for k,v in data.items() if meta[k]["group"] in labels}
            scores[m]["groups"][name]=dict(programs=blind_summary(subset(cases)),judge=decision_summary(subset(direct)),
                                          probes=probe_summary(subset(probes)))
    return scores
