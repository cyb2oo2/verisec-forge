"""Independent structural and transcript checks. Python standard library, no imports of package code."""
import ast
from collections import Counter
from itertools import product
import math
import re
from common import check,read,require,sha
from tasks import corpus,partition,TAGS,KEYS
from domain import promptset,values,shown
from score import evaluate
from domain_score import evaluate as domain_results

def audit_design():
    prior=set(read("../excluded.json"))
    prior.update(sha(p["normalized"]) for p in read("../origins.json")["projects"].values())
    def normalize(x):
        return re.sub("[^a-z0-9]","",x.lower())
    members=read("projects.json")
    obs=read("observed.json")
    seen=set()
    for k,p in members.items():
        ids={normalize(alias) for alias in (k,p["distribution"],(p["project"] or k).split("/")[-1])}
        require(not ids.intersection(seen) and not prior.intersection({sha(i) for i in ids}),k)
        seen.update(ids)
        require(sha(obs[k]["values"])==sha(p["expected"]),k)
        require(len(set(obs[k]["calls"]))==3 and len(p["doc_sha256"])==64,k)
        a,b,c=obs[k]["values"]
        require((a==b)^(a==c),k)
    split=partition()
    require(len(split["main"])==16 and len(split["confirmation"])==8,"split")
    require(set(members)==set(obs)==set(split["main"]+split["confirmation"]),"coverage")

def bag(text):
    return Counter(re.findall(r"\w+|[^\w\s]",text))

def audit_prompts(q,supp):
    # Read visible text independently, including active scope and value equality.
    out={}
    for group,projects in partition().items():
        preserved=0
        for k in projects:
            for focus in TAGS:
                cases=[]
                flags=[]
                for order in (0,1):
                    root=f"{k}/{focus}/{order}/"
                    records=[]
                    for condition in ("eq","ne","missing","conflict"):
                        t,options=q[root+"full/"+condition]
                        cases.append(bag(t))
                        records.append(t.split("Both sources")[0])
                        values_text=re.findall(r"^(Baseline|Blue|Gold): .+ -> (.+)$",t,re.M)
                        outputs={name:ast.literal_eval(v) for name,v in values_text}
                        require(len(values_text)==len(outputs)==3,"trace")
                        equal=outputs["Baseline"]==outputs[focus]
                        live=re.findall(r"^(North|South) policy: .*?LIVE for (Blue|Gold).*?must (stay|differ)",t,re.M)
                        require(len(live)==2,"online rules")
                        obligations={s:"off" if tag!=focus else ("eq" if effect=="stay" else "ne") for s,tag,effect in live}
                        constraints=[effect=="stay" for _,tag,effect in live if tag==focus]
                        truth="missing" if not constraints else "conflict" if len(constraints)>1 else "pass" if constraints[0]==equal else "fail"
                        out[k,focus,order,condition]=(truth,obligations,"eq" if equal else "ne",dict((s,tag) for s,tag,e in live))
                        if condition in ("eq","ne"):
                            for view in ("code","blind"):
                                hidden,opts=q[root+view+"/"+condition]
                                require(" -> " not in hidden and options==opts,"visibility control")
                                require(("locked_unit" in hidden)==(view=="code"),"source masking")
                            require(len(q[root+"simple/"+condition][1])==2,"plain format")
                    require(len(set(records))==1,"trace changed within quartet")
                    flags.append([name for name,_ in values_text][1:])
                    if order==0 and focus=="Blue":
                        preserved+=int(equal)
                require(flags[0]==flags[1][::-1],"edit display order")
                require(all(v==cases[0] for v in cases),"quartet lexical inventory")
            for field in ("verdict","value"):
                alltexts=[bag(t) for name,(t,_) in supp.items() if name.startswith(k+"/") and "/"+field+"/" in name]
                require(len(alltexts)==8 and all(x==alltexts[0] for x in alltexts),"domain lexical inventory")
                for status in KEYS:
                    a,b=[supp[f"{k}/task/{j}/{field}/{status}"][0] for j in (0,1)]
                    require((a.index("River record")<a.index("Hill record"))!=(b.index("River record")<b.index("Hill record")),"policy position")
                    require(("Recorded return:" in a)==(field=="verdict"),"unseen witness")
        require(preserved*2==len(projects),"assignment balance")
    require(len(out)==384 and len(q)==1248 and len(supp)==432,"sample")
    return out

def independently_decode(archive,questions):
    picked={}
    for key,(question,opts) in questions.items():
        scores=archive["records"][key]["scores"]
        n=len(opts)
        totals=[math.fsum(scores[i][(j-i)%n] for i in range(n)) for j in range(n)]
        picked[key]=opts[totals.index(max(totals))]
    return picked

def transcript(q,supp,truth,main,domain):
    for model in read("../models.json"):
        picks=independently_decode(read("raw/"+model+".json"),q)
        for row in main[model]:
            k,f,o,c=(row[x] for x in ("case","focus","order","cond"))
            label,specs,observation,live=truth[k,f,o,c]
            require(label==row["expected"] and specs==row["obligations"] and observation==row["actual"] and live==row["live"],"wrong target")
            root=f"{k}/{f}/{o}/"
            require(row["observed"]==picks[root+"obs"],"wrong comparison")
            for source,tag in live.items():
                actual=picks[f"{k}/{f}/scope/{source}/{tag}"]
                require(actual==row["selected"][source],"wrong source")
            for mode,view in [("direct","full"),("simple","simple"),("code","code"),("blind","blind")]:
                if view!="full" and c not in ("eq","ne"):
                    continue
                require(picks[root+view+"/"+c]==row["answers"][mode],mode)
        picks=independently_decode(read("domain_raw/"+model+".json"),supp)
        for k,row in domain[model].items():
            _,a,b=values(k)
            labels={"value "+shown(a):"pass","value "+shown(b):"fail","missing":"missing","conflict":"conflict"}
            for record in row["answers"]:
                root=f"{k}/task/{record['order']}/"
                status=record["expected"]
                require(record["verdict"]==picks[root+"verdict/"+status],"wrong verdict")
                require(record["value"]==labels[picks[root+"value/"+status]],"wrong value")

def main():
    for f in ("protocol","domain","predictions","domain_predictions","release"):
        check(f+".lock.json")
    audit_design()
    questions=corpus({k:"locked_unit" for k in read("projects.json")})
    supp=promptset()
    truth=audit_prompts(questions,supp)
    print("Verified disjoint aliases, presentations, evidence assignments and 24 alternative values.")
    result,rows=evaluate()
    summary,extra=domain_results()
    for name,content in [("results",result),("traces",rows),("domain_results",summary),("domain_traces",extra)]:
        require(sha(content)==sha(read(name+".json")),name)
    transcript(questions,supp,truth,rows,extra)
    print("PASS: 5,040 questions, 17,568 rotations, both strata, all three models.")
if __name__=="__main__":
    main()
