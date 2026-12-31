"""Rebuild numeric tables, references, decision tool and post hoc coverage analysis."""
from urllib.parse import quote
import json
from endpoints import *
from budget import assess,archive
from costs import costs


def pct(a,b=1):
    return f"{100*a/b:.2f}%" if b else "–"


def table(out,header,records):
    h=header.split()
    out+=["","| "+" | ".join(h)+" |","|"+"---|"*len(h)]
    for row in records:
        require(len(h)==len(row),"table shape")
        out.append("| "+" | ".join(map(str,row))+" |")
    out.append("")


def details(p,t,z):
    logs={m:read("raw/"+m+".json")["answers"]for m in MODELS}
    risks={row["id"]:row for row in archive()}
    require(list(risks.values())==[json.loads(x)for x in (HOME/"backtest.jsonl").read_bytes().splitlines()],"backtest replay")
    docs=["# Source credits and all matched calls","",
          "Upstream links point to the pinned declarations. Coordinates use normalized Python, 1-based lines "
          "and 0-based columns before optional spacing adjustment. The exchange is experimental. "
          "The edited version is not attributed to the project. All 480 additional inputs are in [panel.json](panel.json)."]
    cases=[]
    for s in p["selected"]:
        k=s["unit"]
        r=p["roster"][k]
        url=f'https://github.com/{r["repo"]}/blob/{r["rev"]}/{quote(r["file"])}#L{r["line"]}'
        edit=r["attempts"][s["idx"]]["edit"]
        op=" ↔ ".join(f"{sym} (L{line}, {col})"for sym,(line,col)in zip(edit["symbols"],edit["at"]))
        docs+=["",f'## {s["cohort"]} · {r["family"]} · [{r["repo"]}]({url})',"",
               f'`{k}` · `{r["fn"]}` · `{op}` · {s["format"]}']
        entries=[]
        blocks=[]
        for b in s["blocks"]:
            pairs=[]
            for i in range(2):
                item=dict(input=b["inputs"][i],truth=[b["base"],b["change"] if i==b["live"]else b["base"]])
                for m in MODELS:
                    item[m]=[[logs[m][key(b["id"],i,v,j)][0]for j in range(2)]for v in VIEWS]
                pairs.append(item)
            entries.append([b["id"],b["inputs"][b["live"]],b["inputs"][1-b["live"]],b["base"],b["change"]])
            blocks.append(dict(id=b["id"],pairs=pairs))
        table(docs,"Block Changed-input Stable-input Original Edited-on-changed",entries)
        pool=[]
        for i,x in enumerate(s["pool"]):
            a=key(s["tag"],i,"full",0)
            v=t[a]
            pool.append(dict(id=a,input=x,old=v["before"],new=v["after"],scores=risks[a]["scores"],
                             predictions={m:[logs[m][key(s["tag"],i,"full",j)][0]for j in range(2)]for m in MODELS}))
        cases.append(dict(id=k,repo=r["repo"],family=r["family"],url=url,group=s["cohort"],op=op,blocks=blocks,pool=pool))
    return "\n".join(docs),cases


def tables(z,curve):
    out=["# Matched measurements and test selection", "",
         "Q7 and Q3 denote Qwen2.5-Coder 7B and 3B Instruct. N2 is Qwen3.5 2B. DS is DeepSeek-Coder 1.3B Instruct. "
         "**DS failed calibration. Treat its numbers as interface diagnostics only.** A and B are the prespecified groups. "
         "AB is descriptive. See [the protocol](PROTOCOL.md) for thresholds and [cost rules](COST.md).", "",
         "## Calibration and costs","",
         "Twenty examples per control. Valid and Whole are out of 60. The selected interface follows the priority order in [calibration](CALIBRATION.md)."]
    tbl=[]
    for m in MODELS:
        d=z[m]["calibration"]
        for a,h in [*d["dev"].items(),("held-"+d["style"],d["test"])]:
            tbl.append([m,a,h["copy"],h["math"],h["write"],h["valid"],h["whole"],h["passed"]])
    table(out,"Model Interface Copy Math Write Valid Whole Pass",tbl)
    table(out,"Model Format Setup-s Wall-s Peak-GiB Generated-tokens Whole/2700",
          ([m,d["format"],d["setup"],d["wall"],round(d["peak"]/2**30,3),z[m]["generated"],z[m]["strict"]]
           for m in MODELS for d in [z[m]["timing"]]))
    out+=["## Prespecified primary effects", "",
          "Code is correct alignment minus reversed alignment on changed inputs. Utility is the precision difference between "
          "model distribution shift and the old local-disagreement probe at 4/16. Units are percentage points. "
          "Intervals are descriptive 95% percentile owner bootstraps (10,000 draws). Sign tails are exact per cohort."]
    first=[]
    for m in MODELS:
        for g in ("A","B","AB"):
            h=z[m]["groups"][g]
            for what,c in (("code","gain"),("utility","local_delta")):
                d=h[what]
                lo,hi=z[m]["extra"]["groups"][g]["ci"][c]
                first.append([m,g,what,h["n"],h["valid" if what=="code"else "pool_valid"],f'{100*d["delta"]:+.2f}',
                             f"{100*lo:+.2f}",f"{100*hi:+.2f}",d["tail"]if g!="AB"else "–",d["passed"]if g!="AB"else "–"])
    table(out,"Model Group Claim Owners Gate Delta Low High Tail Pass",first)
    out+=["## Matched 2 × 2 calls","",
          "N blocks, 4N calls each view. Before and After are correct integer counts out of 2N per version. "
          "Live and Silent count answer changes when a change is required and when it is not. "
          "Both, Reverse, Stable, All are exact live pairs, reversed live pairs, correct stable pairs and correct quartets. "
          "Pick is expected correct selections out of N choosing one input. Invalid answers count as errors. "
          "The blinded prediction is reused on both versions. The two neighbor controls are model-independent."]
    rows=[]
    for m in MODELS:
        for g in ("A","B","AB"):
            for view in (*VIEWS,"input","static"):
                if m!="Q7"and view in ("input","static"):
                    continue
                h=z[m]["extra"]["groups"][g]["matched"][view]
                rows.append([m if view not in ("input","static")else "kNN",g,view,*[h[u]for u in
                    ("n","invalid","old","new","live","silent","both","reverse","preserved","complete")],h["pick2"]/2])
    table(out,"Model Group View N Invalid Before After Live Silent Both Reverse Stable All Pick",rows)
    out+=["### Renaming the local variables", "",
          "Flip counts distinct valid outputs, Loss and Win count changes of correctness, Both counts answers correct in both versions of the naming scheme."]
    table(out,"Model Group Calls Flip Loss Win Both",
          ([m,g,h["matched"]["full"]["n"]*4,*[h["alias"][a]for a in ("flip","loss","win","both")]]
           for m in MODELS for g,h in z[m]["extra"]["groups"].items()))
    out+=["## Change alerts on the extra pool","",
          "An alert requires two valid different integers. Invalid pairs yield no alert. FNR and FPR use true changed and stable inputs as denominators. "
          "Exact requires both returned integers to be right. These are behavior changes, not defect labels."]
    table(out,"Model Group TP FN FP TN Invalid Exact FNR FPR",
          ([m,g,*[h[a]for a in ("tp","fn","fp","tn","invalid","exact")],pct(h["fn"],h["tp"]+h["fn"]),pct(h["fp"],h["tn"]+h["fp"])]
           for m in MODELS for g,d in z[m]["extra"]["groups"].items() for h in [d["pool"]]))
    out+=["## Captured changed returns by project budget", "",
          "Expected counts across groups under uniform cutoff ties. The first six baselines are common to all models. "
          "Alert ranks integer switches ahead of non-switches. Shift ranks by digit plus other-token distribution change."]
    table(out,"Model Group Selector 1 2 4 8 16",
          ([m if a in ("alert","shift")else "shared",g,a,*[f"{u:.3f}"for u in b]]
           for m in MODELS for g,d in z[m]["extra"]["groups"].items()for a,b in d["budget"].items()
           if m=="Q7"or a in ("alert","shift")))
    out+=["## Additional project coverage after scoring", "",
          "All 30 projects have at least one changed return in this pool. The metric is the expected number of projects with at least one hit. "
          "This follow-up was added after primary scoring. Counts reflect uniform ties. The [portable audit](budget.py) uses no external packages."]
    table(out,"Selector Hits/120 Precision Recall Projects/30",
          ([a,f'{v["hits"]:.3f}',pct(v["precision"]),pct(v["recall"]),f'{v["groups_found"]:.3f}']for a,v in curve["4"]["policies"].items()))
    out+=["## Family sensitivity on the combined set", "",
          "Within and leave-one-family-out differences of code alignment and policy precision versus the local probe in percentage points. "
          "A single project within a family is anecdotal."]
    table(out,"Model Family Projects Code-within Utility-within Code-omit Utility-omit",
          ([m,f,h["n"],*[f"{100*x:+.2f}"for v in ("within","leave")for x in h[v][:2]]]
           for m in MODELS for f,h in z[m]["extra"]["groups"]["AB"]["families"].items()))
    out+=["[Machine-readable results](results.json) · [Timing replay](cost-results.json) · [All cases](CASES.md) · [How to reproduce](REPRODUCE.md)"]
    return "\n".join(out)


def render():
    check("protocol")
    check("forecasts")
    original=read("forecast-original.json")
    pins=read("forecasts.lock.json")
    require(set(pins)==set(original)and [k for k in pins if pins[k]!=original[k]]==["rank_run.py"],"amendment")
    require(original["rank_run.py"]==sha((HOME/"rank_run.py").read_bytes().replace(b"import json\n",b"",1)),"import correction")
    z=read("results.json")
    docs,cases=details(read("panel.json"),read("truth.json"),z)
    lines=(HOME/"backtest.jsonl").read_bytes().splitlines()
    curve={str(i):assess(lines,i)for i in range(1,17)}
    for i,b in enumerate((1,2,4,8,16)):
        for m in MODELS:
            require(math.isclose(curve[str(b)]["policies"][m]["hits"],z[m]["extra"]["groups"]["AB"]["budget"]["shift"][i]),"budget")
    c=costs()
    require(c==read("cost-results.json"),"cost")
    payload=encode(dict(cases=cases,curve=curve,warm=c["warm"])).decode().replace("<","\\u003c")
    html=(HOME/"template.html").read_text(encoding="utf8")
    require(html.count("@@DATA@@")==1,"template")
    return {"CASES.md":docs,"TABLES.md":tables(z,curve),"explore.html":html.replace("@@DATA@@",payload)}


if __name__=="__main__":
    for name,text in render().items():
        buf=(text.rstrip()+"\n").encode()
        path=HOME/name
        if "--check"in sys.argv:
            require(path.read_bytes()==buf,"drift "+name)
        else:
            path.write_bytes(buf)
        print(name,len(buf))
