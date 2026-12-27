"""Score diagnostic only after the two model archives have been sealed."""
from collections import Counter,defaultdict
from common import read,save,sha,require,check
from tasks import KEYS,partition,rng
from domain import promptset,shown,values
from witness import audit
from score import predict,interval

def trace(log,questions):
    require(set(log["records"])==set(questions),"domain completeness")
    picks={}
    ties=Counter()
    costs=defaultdict(lambda:dict(positions=0,seconds=0.,tokens=0,padded=0))
    for batch in log["batches"]:
        d=costs[batch["view"]]
        for f in d:
            d[f]+=batch[f]
    for d in costs.values():
        d["seconds"]=round(d["seconds"],6)
    for name,(_,opts) in questions.items():
        pred,tie=predict(log["records"][name]["scores"],opts)
        if tie:
            ties[name.split("/")[3]]+=1
        picks[name]=pred
    rows={}
    for group,projects in partition().items():
        for k in projects:
            _,y,alt=values(k)
            codes={"value "+shown(y):"pass","value "+shown(alt):"fail","missing":"missing","conflict":"conflict"}
            plain=[codes[picks[f"{k}/task/0/plain/{i}"]] for i in range(2)]
            decisions=[]
            for order in (0,1):
                for status in KEYS:
                    verdict=picks[f"{k}/task/{order}/verdict/{status}"]
                    required=codes[picks[f"{k}/task/{order}/value/{status}"]]
                    decisions.append(dict(order=order,expected=status,verdict=verdict,value=required))
            rows[k]=dict(group=group,plain=plain,answers=decisions)
    return rows,dict(views=dict(costs),load_s=log["load"],peak_bytes=log["peak_bytes"],ties=dict(ties))

def stats(rows):
    n=len(rows)
    decisions=[r for p in rows for r in p["answers"]]
    def complete(fields,scope=KEYS):
        return sum(all(all(r[f]==r["expected"] for f in fields)
                       for r in p["answers"] if r["expected"] in scope) for p in rows)
    out=dict(n=n,plain_pair=sum(p["plain"]==KEYS[:2] for p in rows),
        plain_correct=sum(v==KEYS[i] for p in rows for i,v in enumerate(p["plain"])),
        joint=complete(["value","verdict"]),joint_clear=complete(["value","verdict"],KEYS[:2]),
        joint_decisions=sum(r["value"]==r["verdict"]==r["expected"] for r in decisions))
    for field in ("verdict","value"):
        matrix=[[sum(r["expected"]==a and r[field]==b for r in decisions) for b in KEYS] for a in KEYS]
        hit=complete([field])
        out[field]=dict(matrix=matrix,complete=hit,complete_ci=interval(hit,n),
            determinate_pair=complete([field],KEYS[:2]),abstain_pair=complete([field],KEYS[2:]),
            correct=sum(row[i] for i,row in enumerate(matrix)),
            order_stable=sum(p["answers"][i][field]==p["answers"][i+4][field] for p in rows for i in range(4)),
            unsafe=sum(sum(row[:2]) for row in matrix[2:]),over_refusal=sum(sum(row[2:]) for row in matrix[:2]))
    return out

def evaluate():
    audit()
    check("predictions.lock.json")
    check("domain_predictions.lock.json")
    base=check("domain.lock.json")
    questions=promptset()
    out={}
    allrows={}
    for m in read("../models.json"):
        log=read("domain_raw/"+m+".json")
        require(log["protocol"]==base and log["model"]==m,"log binding")
        rows,c=trace(log,questions)
        allrows[m]=rows
        out[m]=dict(cost=c)
        for g in ("main","confirmation","all"):
            out[m][g]=stats([v for v in rows.values() if g=="all" or v["group"]==g])
    return out,allrows

if __name__=="__main__":
    import sys
    result,details=evaluate()
    for name,content in [("domain_results.json",result),("domain_traces.json",details)]:
        if "--record" in sys.argv:
            save(name,content)
        else:
            require(sha(content)==sha(read(name)),name)
    print("Checked application-level answers and counterfactual value selections.")
