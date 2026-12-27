"""Offline paired evaluation. No model loading, network, or upstream execution."""
from collections import Counter,defaultdict
import math
from common import read,save,sha,check,require
from tasks import corpus,KEYS,TAGS,partition,placements,placement,rng

RESOLVED=set(KEYS[:2])
REFUSE=set(KEYS[2:])
CONDITIONS=("eq","ne","missing","conflict")
MODES=("direct","compose","oracle_output","oracle_scope","grammar","first","refuse")

def classify(relation,specs):
    active=set(specs.values())-{"off"}
    if not active:
        return "missing"
    if len(active)==2:
        return "conflict"
    return "pass" if relation in active else "fail"

def predict(scores,options):
    votes={c:[] for c in options}
    orders=placements(options)
    require(len(scores)==len(options),"row count")
    for row,order in zip(scores,orders,strict=True):
        require(len(row)==len(order) and all(math.isfinite(v) for v in row),"bad logits")
        for x,v in zip(order,row):
            votes[x].append(v)
    totals={a:math.fsum(v) for a,v in votes.items()}
    winner=max(options,key=totals.get)
    return winner,sum(v==totals[winner] for v in totals.values())>1

def interpret(record):
    """A literal baseline, using only the visible task, not the condition ID."""
    import re
    target,=re.findall(r"Evaluate ONLY the (Blue|Gold) edit",record)
    returns=dict(re.findall(r"^(Baseline|Blue|Gold): .+ -> (.+)$",record,re.M))
    obs="eq" if returns[target]==returns["Baseline"] else "ne"
    rules={}
    for source,line in re.findall(r"^(North|South) policy: (.+)$",record,re.M):
        relevant=("LIVE for "+target) in line
        rules[source]=("eq" if "stay the same" in line else "ne") if relevant else "off"
    require(len(rules)==2,"missing policy")
    return classify(obs,rules)

def decisions(log,questions):
    require(set(log["records"])==set(questions),"incomplete log")
    by_view=defaultdict(lambda:dict(positions=0,tokens=0,padded=0,seconds=0.0))
    for b in log["batches"]:
        item=by_view[b["view"]]
        for field in item:
            item[field]+=b[field]
    for v in by_view.values():
        v["seconds"]=round(v["seconds"],6)
    predictions={}
    ties=Counter()
    batch_counts=Counter()
    for k,(q,opts) in questions.items():
        row=log["records"][k]
        b=row["batch"]
        view="scope" if "/scope/" in k else k.split("/")[3]
        require(log["batches"][b]["view"]==view and len(row["ids"])==64,"batch assignment")
        batch_counts[b]+=len(opts)
        predictions[k],tie=predict(row["scores"],opts)
        if tie:
            ties[view]+=1
    require(all(batch_counts[j]==b["positions"] for j,b in enumerate(log["batches"])),"positions")
    rows=[]
    observed=read("observed.json")
    for group,names in partition().items():
        for k in names:
            y=observed[k]["values"]
            for focus in TAGS:
                lay=placement(k,focus)
                obs="eq" if y[0]==y[lay["index"][focus]] else "ne"
                other=next(t for t in TAGS if t!=focus)
                for order in (0,1):
                    key=f"{k}/{focus}/{order}/"
                    first=lay["display"][order]==focus
                    judged=predictions[key+"obs"]
                    for cond in CONDITIONS:
                        live={s:focus if cond in ("conflict",sign) else other for s,sign in lay["meaning"].items()}
                        gold_specs={s:lay["meaning"][s] if tag==focus else "off" for s,tag in live.items()}
                        found={s:predictions[f"{k}/{focus}/scope/{s}/{tag}"] for s,tag in live.items()}
                        expected=classify(obs,gold_specs)
                        question,opts=questions[key+"full/"+cond]
                        answers={"direct":predictions[key+"full/"+cond],
                             "compose":classify(judged,found),"oracle_output":classify(obs,found),
                             "oracle_scope":classify(judged,gold_specs),"grammar":interpret(question),
                             "first":classify("eq" if first else "ne",gold_specs),"refuse":"missing"}
                        require(answers["grammar"]==expected,"unfaithful text parser")
                        if expected in RESOLVED:
                            for view in ("code","blind","simple"):
                                answers[view]=predictions[key+view+"/"+cond]
                        rows.append(dict(case=k,split=group,focus=focus,order=order,first=first,
                            cond=cond,expected=expected,actual=obs,observed=judged,live=live,
                            obligations=gold_specs,selected=found,answers=answers))
    return rows,dict(views=dict(by_view),load_s=log["load"],peak_bytes=log["peak_bytes"],ties=dict(ties))

def metric(rows,mode):
    correct=lambda r:r["answers"][mode]==r["expected"]
    committed=lambda r:r["answers"][mode] in RESOLVED
    by=defaultdict(list)
    for r in rows:
        by[r["case"],r["focus"]].append(r)
    matrix=[[sum(r["expected"]==a and r["answers"][mode]==b for r in rows) for b in KEYS] for a in KEYS]
    def complete(f):
        return sum(all(f(r) for r in group) for group in by.values())
    def proof(r):
        return r["actual"]==r["observed"] and r["obligations"]==r["selected"]
    def both(categories):
        return complete(lambda r:r["expected"] not in categories or correct(r))
    total=len(rows)
    resolved=[r for r in rows if r["expected"] in RESOLVED]
    ambiguous=[r for r in rows if r["expected"] in REFUSE]
    stability=0
    for group in by.values():
        for cond in CONDITIONS:
            a,b=[r["answers"][mode] for r in group if r["cond"]==cond]
            stability+=a==b
    clean=[k+"@"+f for (k,f),g in by.items() if all(map(correct,g))]
    commit=sum(map(committed,rows))
    return dict(n=total,focus=len(by),complete=len(clean),successes=clean,
        any_project=len({v.split("@")[0] for v in clean}),both_project=sum(n==2 for n in Counter(v.split("@")[0] for v in clean).values()),
        determinate_pair=both(RESOLVED),abstain_pair=both(REFUSE),
        correct=sum(map(correct,rows)),matrix=matrix,stable=stability,
        joint=complete(lambda r:correct(r) and proof(r)),proof=complete(proof),
        fail_hits=matrix[1][1],miss=sum(matrix[1])-matrix[1][1],false_alarm=matrix[0][1],
        commits=commit,selective_errors=sum(committed(r) and not correct(r) for r in rows),
        on_clear_abstain=sum(not committed(r) for r in resolved),
        on_ambiguous_commit=sum(map(committed,ambiguous)),on_ambiguous_alarm=matrix[2][1]+matrix[3][1],
        refusal_correct=matrix[2][2]+matrix[3][3],resolved_correct=matrix[0][0]+matrix[1][1])

def rate(rows,a):
    return sum(r["answers"][a]==r["expected"] for r in rows)/len(rows)

def interval(x,n):
    z=1.959963984540054
    p=x/n
    center=(p+z*z/(2*n))/(1+z*z/n)
    h=z*math.sqrt((p*(1-p)+z*z/(4*n))/n)/(1+z*z/n)
    return [max(0.,round(center-h,6)),min(1.,round(center+h,6))]

def paired_sign(values):
    w=sum(x>0 for x in values)
    l=sum(x<0 for x in values)
    n=w+l
    p=min(1.0,2.0*sum(math.comb(n,i) for i in range(min(w,l)+1))/2**n)
    return dict(wins=w,losses=l,ties=len(values)-n,p=p)

def summarize(rows):
    n=len(rows)
    require(n%16==0,"project block")
    stats={mode:metric(rows,mode) for mode in MODES}
    clear=[r for r in rows if r["expected"] in RESOLVED]
    stats["visibility"]={v:dict(correct=sum(r["answers"][v]==r["expected"] for r in clear),
        pair=sum(all(x["answers"][v]==x["expected"] for x in clear if x["case"]==k and x["focus"]==f)
            for k in sorted({r["case"] for r in clear}) for f in TAGS))
        for v in ["direct","code","blind","simple"]}
    stats["components"]=dict(observation=sum(r["observed"]==r["actual"] for r in rows[::4]),
        scope=sum(r["obligations"]==r["selected"] for r in rows),
        complete_evidence=sum(r["obligations"]==r["selected"] and r["observed"]==r["actual"] for r in rows))
    unique={}
    for r in rows:
        for s,t in r["live"].items():
            unique[r["case"],r["focus"],s,t]=r["obligations"][s]==r["selected"][s]
    stats["components"]["source_correct"]=sum(unique.values())
    stats["components"]["source_n"]=len(unique)
    return stats

def resample(rows,group,summary):
    names=sorted({r["case"] for r in rows})
    n=len(names)
    bins=defaultdict(list)
    for k in names:
        block=[r for r in rows if r["case"]==k]
        clear=[r for r in block if r["expected"] in RESOLVED]
        d=metric(block,"direct")
        for field,den in (("complete",2),("determinate_pair",2),("abstain_pair",2),("joint",2),
                          ("fail_hits",4),("false_alarm",4),("on_ambiguous_commit",8),("on_clear_abstain",8)):
            bins[field].append(d[field]/den)
        bins["compose_complete"].append(metric(block,"compose")["complete"]/2)
        for a,b in [("direct","code"),("code","blind")]:
            bins[a+"_minus_"+b].append(rate(clear,a)-rate(clear,b))
    # Use the same bootstrap draws for every measure and model within a split.
    random=rng("bootstrap",group)
    samples=[[random.randrange(n) for _ in names] for _ in range(10000)]
    ci={}
    for measure,v in bins.items():
        dist=sorted(sum(v[j] for j in sample)/n for sample in samples)
        ci[measure]=dict(mean=round(sum(v)/n,6),lo=round(dist[249],6),hi=round(dist[9749],6))
        if "_minus_" in measure:
            ci[measure].update(paired_sign(v))
    ci["any_project_wilson"]=interval(summary["direct"]["any_project"],n)
    return ci

def evaluate():
    protocol=check("protocol.lock.json")
    check("predictions.lock.json")
    questions=corpus({k:"<locked implementation>" for k in read("projects.json")})
    results={}
    traces={}
    for model in read("../models.json"):
        log=read(f"raw/{model}.json")
        require(log["model"]==model and log["protocol"]==protocol,model)
        rows,cost=decisions(log,questions)
        traces[model]=rows
        report=dict(cost=cost)
        for group in ("main","confirmation","all"):
            sample=[r for r in rows if group=="all" or r["split"]==group]
            report[group]=s=summarize(sample)
            s["uncertainty"]=resample(sample,group,s)
        results[model]=report
    return results,traces

if __name__=="__main__":
    import sys
    result,details=evaluate()
    for name,content in [("results.json",result),("traces.json",details)]:
        if "--record" in sys.argv:
            save(name,content,compact=name=="traces.json")
        else:
            require(sha(content)==sha(read(name)),name)
    print("Recomputed model outcomes and paired intervals.")
