"""Offline analysis with paired project accounting. Nothing here is used by a selector."""
from collections import Counter
from itertools import combinations,permutations
from math import comb,fsum,log2
from statistics import mean
from time import perf_counter
from utils import check,require,read,sha,save,ROOT
from family import Panel,PROJECTS,CLOSED,OLD,TARGETS,OPS,path,Space
from prompts import ARMS,update

POLICIES=("random","lex","shape","entropy","gain","plan")
MODELS=("Q7","Q1","DS")
BUDGETS=(0,1,2)


def records():
    return {k:read(k+".json") for k in ("answers","replays","views")}


def average(numbers):
    a=list(numbers)
    return round(fsum(a)/len(a),7) if a else None


def rates(rows):
    require(len(rows)>0,"empty")
    return {k:average(float(r[k]) for r in rows) for k in rows[0]}


def observed(space,asked):
    p=space.p
    left=space.survivors(asked)
    options=space.outcomes(left)
    truth=p.y[space.t]
    action=space.verdict(left)
    alarm=action=="alarm"
    hit=options=={truth}
    different=p.old[space.t]!=truth
    if not left:state="refuted"
    elif len(options)>1:state="ambiguous"
    elif None in options:state="invalid"
    elif hit:state="correct"
    else:state="wrong"
    require((action=="defer")==(state not in ("correct","wrong")),"verdict")
    # An independent observed discrepancy is not sufficient to prove the target changed.
    witness=any(p.old[q] is not None and p.old[q]!=p.y[q] for q in asked)
    return dict(hit=hit,wrong=state=="wrong",defer=action=="defer",refuted=not left,
                ambiguous=state=="ambiguous",invalid=state=="invalid",truth_left=truth in options,
                alarm=alarm,justified_alarm=alarm and hit,miss=different and not alarm,
                false_pass=different and action=="pass",false_alarm=not different and alarm,
                witness=witness,rows=len(left),answers=len(options),eliminated=len(space.population)-len(left),
                entropy=round(space.entropy(left,space.t),8))


def trail(space,asked):
    require(len(asked)==2 and len(set(asked))==2 and set(asked)<=set(space.menu),"two purchases")
    return dict(asked=list(asked),steps=[observed(space,asked[:b]) for b in BUDGETS])


def matched(space,policies):
    outputs={}
    for name in POLICIES[1:]:
        outputs[name]=trail(space,path(space,name))
    random=[rates([observed(space,a) for a in permutations(space.menu,b)]) for b in BUDGETS]
    outputs["random"]=dict(asked=None,steps=random)
    for name,asked in policies.items():
        outputs[name]=trail(space,asked)
    return outputs


def rank(bank,t,menu):
    indices=(t,*menu)
    return len({tuple(row[j] for j in indices) for row in bank.values()})


def proposals(p,nominees):
    # Same number of operator slots for the model and all 220 uniform triples.
    def describe(ops):
        b=p.bank(OLD,ops)
        s=Space(p,1,b)
        a=path(s,"gain")
        out=observed(s,a)
        return dict(compatible=len(b)-1,distinct=len(s.rows)-1,
            correct_possible=p.y[1] in s.outcomes(s.population),
            nontrivial=any(v[1]!=p.old[1] and v[1] is not None for v in b.values()),
            offers_correction=p.old[1]!=p.y[1] and p.y[1] in s.outcomes(s.population),
            hit=out["hit"],wrong=out["wrong"],refuted=out["refuted"])
    return dict(chosen=nominees,model=describe(nominees),random=rates([describe(x) for x in combinations(OPS,3)]))


def episode(p,t,mode,H):
    s=p.space(t,mode)
    route="matrix" if mode==CLOSED else "old"
    prefix=f"{p.k}/{t}/"
    policies={m:H[m][prefix+route] for m in MODELS}
    # Replay the same call-only route across both families. Its prompt contains
    # no forecasts and receives exactly the same answers.
    policies["text"]=H["Q7"][prefix+"text"]
    if mode==CLOSED:
        policies["bare"]=H["Q7"][prefix+"bare"]
    methods=matched(s,policies)
    out=dict(aliases=s.names,rows=s.rows,columns=s.axes,old=s.labels[t][p.old[t]],
        truth=s.labels[t].get(p.y[t],-1),replies={str(q):s.response(q) for q in s.menu},
        unavailable={str(q):s.labels[q].get(None) for q in s.axes},certificate=s.certificate(),
        full=observed(s,s.menu),methods=methods)
    if mode==CLOSED:
        asked=methods["Q7"]["asked"]
        left=s.survivors(asked)
        decision=H["Q7"][prefix+"matrix/read"]
        exact=s.verdict(left)
        out["reader"]=dict(expected=exact,model=decision,agrees=decision==exact,
            unsupported=exact=="defer" and decision!="defer",fails=decision!=exact and exact!="defer")
    return out


def make_case(k,p,H):
    rec=dict(owner=p.p["repo"].split("/")[0].lower(),split=p.p["split"],eligible=p.eligible,
             reasons=p.reason,change_type=read("review.json")[k]["label"],
             old=p.old,new=p.new,changed=p.old[1]!=p.y[1],
             informative=[q for q in p.menu if p.old[q] is not None and p.old[q]!=p.y[q]],
             added=[q for q in p.menu if p.p["calls"][q]["source"]=="added"])
    if p.eligible:
        rec["proposal"]=proposals(p,H["Q7"][k])
        rec["spaces"]={mode:{str(t):episode(p,t,mode,H) for t in TARGETS} for mode in (CLOSED,OLD)}
    return rec


def exact_sign(w,l):
    n=w+l
    return min(1,round(2*sum(comb(n,i) for i in range(min(w,l)+1))/2**n,7))


def contrast(cases,spaces,a="Q7",b="gain"):
    delta={k:int(v["methods"][a]["steps"][2]["hit"])-int(v["methods"][b]["steps"][2]["hit"]) for k,v in spaces.items()}
    cluster={o:average(d for k,d in delta.items() if cases[k]["owner"]==o) for o in sorted({cases[k]["owner"] for k in spaces})}
    wins=[k for k,d in delta.items() if d>0]
    losses=[k for k,d in delta.items() if d<0]
    return dict(a=a,b=b,wins=wins,losses=losses,ties=len(delta)-len(wins)-len(losses),
                diff=average(delta.values()),sign_p=exact_sign(len(wins),len(losses)),
                owners=len(cluster),owner_mean=average(cluster.values()),
                owner_sign_p=exact_sign(sum(d>0 for d in cluster.values()),sum(d<0 for d in cluster.values())))


def summary(cases,keys,mode,t):
    spaces={k:cases[k]["spaces"][mode][str(t)] for k in keys}
    minima=Counter(str(v["certificate"]["minimum"]) for v in spaces.values())
    report=dict(n=len(spaces),minimum=dict(minima),coverage=0,methods={})
    if not spaces:return report
    report["coverage"]=sum(s["truth"]!=-1 for s in spaces.values())
    report["possible"]=sum(s["certificate"]["minimum"] in BUDGETS for s in spaces.values())
    report["full"]=rates([s["full"] for s in spaces.values()])
    for a in next(iter(spaces.values()))["methods"]:
        steps=[rates([s["methods"][a]["steps"][b] for s in spaces.values()]) for b in BUDGETS]
        owners={cases[k]["owner"] for k in spaces}
        wt=average(mean(s["methods"][a]["steps"][2]["hit"] for k,s in spaces.items() if cases[k]["owner"]==o) for o in owners)
        report["methods"][a]=dict(steps=steps,owner_hit=wt)
    report["effects"]={b:contrast(cases,spaces,"Q7",b) for b in ("gain","shape","plan","text")}
    if mode==CLOSED:
        report["effects"]["bare"]=contrast(cases,spaces,"Q7","bare")
        report["reader"]=dict(Counter(s["reader"]["expected"]+"-"+s["reader"]["model"] for s in spaces.values()))
        def reason(s):
            if s["certificate"]["minimum"] not in BUDGETS:return "no_certificate"
            if not s["methods"]["Q7"]["steps"][2]["hit"]:return "question_loss"
            if not s["reader"]["agrees"]:return "reader_loss"
            return "supported"
        report["breakdown"]=dict(Counter(reason(s) for s in spaces.values()))
    return report


def cost(log):
    data={}
    for stage,v in log["stages"].items():
        for arm in sorted({b["arm"] for b in v["batches"]}):
            data[stage+"/"+arm]={k:round(fsum(b[k] for b in v["batches"] if b["arm"]==arm),5)
                                 for k in ("positions","tokens","seconds")}
    return dict(breakdown=data,load=log["load"],peak=log["peak"],
        total={k:round(fsum(v[k] for v in data.values()),4) for k in ("positions","tokens","seconds")})


def evaluate():
    data=records()
    logs={m:read(f"raw/{m}.json") for m in MODELS}
    H={m:v["history"] for m,v in logs.items()}
    cases={k:make_case(k,Panel(k,data),H) for k in PROJECTS}
    qualified=[k for k,x in cases.items() if x["eligible"]]
    groups=dict(all=qualified,
        main=[k for k in qualified if cases[k]["split"]=="main"],
        confirmation=[k for k in qualified if cases[k]["split"]=="confirmation"],
        changed=[k for k in qualified if cases[k]["changed"]],
        stable=[k for k in qualified if not cases[k]["changed"]],
        repairs=[k for k in qualified if cases[k]["changed"] and cases[k]["change_type"]=="repair"],
        informative=[k for k in qualified if cases[k]["informative"]])
    metrics={g:{mode:{str(t):summary(cases,keys,mode,t) for t in TARGETS} for mode in (CLOSED,OLD)} for g,keys in groups.items()}
    models={m:cost(v) for m,v in logs.items()}
    prop={g:{a:rates([cases[k]["proposal"][a] for k in keys]) for a in ("model","random")} for g,keys in groups.items() if keys}
    return dict(groups=groups,metrics=metrics,cost=models,proposals=prop),cases


if __name__=="__main__":
    check("decisions")
    check("grading")
    require(not (ROOT/"results.json").exists(),"results exist")
    result,cases=evaluate()
    save("results.json",result)
    save("cases.json",cases,compact=True)
    print({g:len(v) for g,v in result["groups"].items()})
