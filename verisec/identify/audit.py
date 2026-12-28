"""Retrospective diagnostics. Keep issue matching, transfer and hue audit separate."""
from collections import Counter
import sys

import hue
from common import sha, read, require, save, ROOT
from variants import grid, panel, check_value, REPORTS
from score import decision, cost
from tasks import MODELS
from measurement import reader_means

# Manually transcribed expected fields, never parsed from a patch.
EXPECT = {"color-convert":[298.8235294117647,100,0], "decamelize":"hello$&world",
          "indent-string":" foo\r\n bar", "pretty-ms":"0:00"}


def classify(value, target):
    return "abstain" if value==2 else "match" if value==target else "wrong"


def audit():
    traces = read("executions.json")
    issues = read("tracker.json")
    properties, trials = {}, {}
    for k, data in read("variants.json").items():
        report = issues[k]["records"][str(REPORTS[k])]
        require(report["eligible"],k)
        expected = EXPECT[k]
        require(sha(traces[k]["after"]["returned"]["value"])==sha(expected) and
                sha(traces[k]["before"]["returned"]["value"])!=sha(expected),k)
        counts, novel = Counter(), []
        for args, old, new in zip(grid(k),data["before"]["rows"],data["after"]["rows"],strict=True):
            different = sha(old["value"])!=sha(new["value"])
            if different:
                novel.append(new["value"])
            counts[("changed" if different else "same")+"_"+ "".join(
                "pass" if check_value(k,args,**x) else "fail" for x in (old,new))]+=1
        properties[k]=dict(counts)
        for i,((call,pair),answer) in enumerate(zip(panel(k,data),[expected]+novel[:4],strict=True)):
            target,=[j for j,v in enumerate(pair) if sha(v)==sha(answer)]
            trials[f"{k}/{i}"]=dict(call=call,options=pair,target=target,
                copy=classify(next((j for j,v in enumerate(pair) if sha(v)==sha(expected)),2),target),
                lookup="abstain" if i else "match")
    results = {}
    for m in MODELS:
        log = read(f"raw/{m}-transfer.json")
        cal = read(f"raw/{m}-calibration.json")["records"]
        controls = read("controls.json")[m]["cases"]
        def force(k,tag):
            a,b,_ = reader_means(cal[k+"/"+tag]["scores"])
            return int(b>a)
        forced=[k for k,v in controls.items() if all(force(k,t)==v["gold"][t] for t in ("yes","no"))]
        decisions, counts = {}, {}
        for key, case in trials.items():
            k,i = key.split("/")
            decisions[key]={}
            for view in ("issue","none"):
                d=decision(log["records"][f"{k}/{view}/{i}"])
                decisions[key][view]=dict(**d,result=classify(d["answer"],case["target"]))
        for kind in ("same","fresh"):
            keys=[j for j in trials if j.endswith("/0")== (kind=="same")]
            counts[kind]={v:dict(Counter(decisions[j][v]["result"] if v in ("issue","none")
                          else trials[j][v] for j in keys)) for v in ("issue","none","lookup","copy")}
            counts[kind]["by_project"]={k:dict(Counter(decisions[j]["issue"]["result"]
                            for j in keys if j.startswith(k+"/"))) for k in REPORTS}
            counts[kind]["gain"]=[j for j in keys if decisions[j]["issue"]["result"]=="match"
                                   and decisions[j]["none"]["result"]!="match"]
            counts[kind]["loss"]=[j for j in keys if decisions[j]["none"]["result"]=="match"
                                   and decisions[j]["issue"]["result"]!="match"]
            counts[kind]["beyond_copy"]=[j for j in counts[kind]["gain"] if trials[j]["copy"]!="match"]
        results[m]=dict(cost=cost(log),calibration_cost=cost(read(f"raw/{m}-calibration.json")),
                        force_binary_after_scoring=forced,counts=counts,decisions=decisions)
    return dict(issues={k:sum(r["eligible"] for r in v["records"].values()) for k,v in issues.items()},
                properties=properties,trials=trials,models=results,
                hue={s:hue.summarize(rows) for s,rows in read("hue.json").items()})


if __name__=="__main__":
    a=audit()
    if "--record" in sys.argv:
        require(not (ROOT/"audit.json").exists(),"no overwrite")
        save("audit.json",a)
    require(sha(read("audit.json"))==sha(a),"audit")
    print(a["issues"],a["properties"])
    for m,u in a["models"].items():
        print(m,u["counts"],u["force_binary_after_scoring"])
