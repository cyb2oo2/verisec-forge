"""Build reports and the local, self-contained viewer only from published artifacts."""
from urllib.parse import quote
from score import *
from localize import localize


def table(out,columns,rows):
    out.extend(["", "| "+" | ".join(columns.split())+" |","|"+"---|"*len(columns.split())])
    for row in rows:
        require(len(row)==len(columns.split()),"columns")
        out.append("| "+" | ".join(map(str,row))+" |")
    out.append("")


def pp(n,d):
    return f"{100*n/d:+.2f}"


def rate(n,d):
    return f"{n}/{d} ({100*n/d:.2f}%)"


def tables(res,logs):
    out=["# Frozen measurements", "",
         "Q7 is Qwen2.5-Coder 7B, Q1 is Qwen2.5-Coder 1.5B and DS is DeepSeek-Coder 1.3B. "
         "All are instruction checkpoints. See the [protocol](PROTOCOL.md) for eligibility. "
         "Only Q7 free responses in A and B test the primary claim. AB is descriptive. "
         "Every invalid output stays in the denominator.", "",
         "## Calibration", "",
         "Each task has 20 calls. The validity column is out of 60. This gate precedes the cohort validity check."]
    table(out,"Reader Model Setting Copy Math Write Valid Pass",
          ([reader,m,a,t["copy"],t["math"],t["write"],t["valid"],t["pass"]]
           for reader in ("free","digit") for m in MODELS for a,t in res[m][reader]["calibration"].items()))
    for method in ("free","digit"):
        out+=["## "+("Free integer" if method=="free" else "Best of ten digits"),"",
              "T is the correct digit, F the paired alternative. The gap is the accuracy change in percentage "
              "points when that digit replaces its filler. D is the change in the T gap compared with Off. "
              "The tail enumerates all owner sign assignments. Gate includes control and crossed validity."]
        rows=[]
        cells=[]
        switches=[]
        compare_rows=[]
        for m in MODELS:
            for g in ("A","B","AB"):
                z=res[m][method]["groups"][g]
                for a in ARMS:
                    d=z["arms"][a]
                    t=d["total"]
                    n=t["n"]
                    e=z["effects"].get(a)
                    rows.append([m,g,a,rate(t["correct"],n),t["invalid"],d["gate"],pp(t["target"],n//2),
                                 pp(t["foil"],n//2),pp(e["count"],e["n"]) if e else "–",
                                 f'{e["tail"]:.7g}' if e else "–"])
                    cells.append([m,g,a,*(rate(d["cells"][k]["correct"],d["cells"][k]["n"])
                                        for k in ("base","00","10","01","11"))])
                    s=d["semantic"]
                    switches.append([m,g,a,s["n"],s["flip"],s["both"],s["reverse"],d["plain"]["both"],
                                     d["target"]["flip"],d["target"]["gained"],d["target"]["lost"],
                                     d["foil"]["flip"],d["positions"]["flip"]])
                    if e:
                        c=e["changes"]
                        xs=list(e["owners"].values())
                        compare_rows.append([m,g,a,c["n"],c["changed"],c["flip"],c["gained"],c["lost"],
                                             sum(x<0 for x in xs),xs.count(0),sum(x>0 for x in xs)])
        table(out,"Model Group Setting Accuracy Invalid Gate T-gap F-gap D Tail",rows)
        out+=["### Correct counts by exposure", "",
              "Plain omits the extra line. The four other cells cross T and F and balance both slot orders."]
        table(out,"Model Group Setting Plain Neither T-only F-only Both",cells)
        out+=["### Input and constant exchanges", "",
              "N pairs per contrast except plain (N/8). Flips require two distinct valid integers. "
              "Both and reverse refer to predicting both changed calls correctly or in the wrong order. "
              "Plain counts both correct on unedited pairs. T wins and losses count corrections or new errors "
              "when inserting the correct digit. Swap reverses the unused tuple."]
        table(out,"Model Group Setting N Input-flips Both Reverse Plain T-flips T-wins T-losses F-flips Swap-flips",switches)
        out+=["### Paired against Off", "",
              "Change includes differences involving invalid responses. Flip requires two valid distinct answers. "
              "The last three columns count owners by the sign of D."]
        table(out,"Model Group Setting N Change Flip Wins Losses Negative Zero Positive",compare_rows)
    out+=["## First-token diagnostics", "",
          "Off gives the raw scores. Log probabilities use all vocabulary tokens, in nats. "
          "Input is the change in log odds of answer a over b between calls a and b. "
          "Cue is the change between the a-only and b-only versions of a fixed call. "
          "A tie contributes to neither sign. The model never sees these two options explicitly."]
    odds=[]
    lp=[]
    for m in MODELS:
        for g in ("A","B","AB"):
            for a in ARMS:
                h=res[m]["odds"][g][a]
                lp.append([m,g,a,*(f'{h["logprob"][k]:.5f}' for k in ("00","10","01","11"))])
                for k in ("semantic","cue"):
                    t=h[k]
                    odds.append([m,g,a,"Input" if k=="semantic" else "Cue",t["n"],t["positive"],
                                 t["ties"],t["negative"],f'{t["mean"]:+.5f}'])
    table(out,"Model Group Setting Neither T-only F-only Both",lp)
    table(out,"Model Group Setting Change N Positive Ties Negative Mean",odds)
    out+=["## Resource use", "",
          "Seconds on one GPU, including 60 controls and 2,304 program prompts per setting. "
          "The setup time is part of wall time. Per-setting timers include output capture and synchronization. "
          "Peak is allocated GPU memory, not total card usage. Token counts include stop tokens and exclude padding after stop."]
    table(out,"Model Native-penalty Setup Wall Peak-GiB Padded-inputs/setting",
          ([m,h["native"],f'{h["setup"]:.2f}',f'{h["wall"]:.2f}',f'{h["peak"]/2**30:.2f}',h["padded"]]
           for m,h in logs.items()))
    table(out,"Model Setting Seconds Generated-tokens",
          ([m,a,f'{h["times"][a]:.2f}',sum(len(t[a][1])for t in h["answers"].values())]
           for m,h in logs.items() for a in ARMS))
    out+=["## Descriptive split after scoring", "",
          "Split Q7 corrections and losses from Off to Full by whether the right digit already appeared. "
          "This is a breakdown of the primary changes, not a separate test."]
    raw=logs["Q7"]["answers"]
    q=read("questions.json")
    transitions=defaultdict(Counter)
    for key,r in q.items():
        if r["task"]=="cross":
            for g in (r["cohort"],"AB"):
                t=r["mask"][r["side"]]
                y=r["answer"]
                transitions[g,t].update(ordered(parse(raw[key]["off"][0]),parse(raw[key]["full"][0]),y,y))
    table(out,"Group T N Changed Both-correct Wins Losses",
          ([g,t,c["n"],c["changed"],c["both"],c["gained"],c["lost"]]
           for (g,t),c in sorted(transitions.items())))
    check("extra")
    extra=localize()
    require(extra==read("scope-results.json"),"exploratory analysis")
    out+=["## Exploratory localization after scoring", "",
          "Q7 on the same calls. All four rows penalize previously generated tokens. Slots adds the two unused digits, "
          "Rest adds the rest of the prompt. Generated and Full are the original endpoints. "
          "These are actual generations. Gaps are in percentage points. Both counts pairs of different inputs "
          "answered exactly. Flips, wins and losses refer to inserting T on a fixed input.", ""]
    entries=[]
    differences=[]
    shifts=[]
    for g,z in extra["groups"].items():
        n=z["n"]
        for a,r in z["arms"].items():
            t=r["total"]
            d=r["target"]
            entries.append([g,a,rate(t["correct"],t["n"]),t["invalid"],pp(t["target"],n),
                            rate(r["semantic"]["both"],n),d["flip"],d["gained"],d["lost"]])
        for a,refs in z["changes"].items():
            for ref,c in refs.items():
                differences.append([g,ref,a,c["changed"],c["gained"],c["lost"]])
        for pair,delta in z["effects"].items():
            shifts.append([g,*pair.split("->"),delta,n,pp(delta,n)])
    table(out,"Group Setting Accuracy Invalid T-gap Both T-flips T-wins T-losses",entries)
    table(out,"Group From To Changed Wins Losses",differences)
    table(out,"Group From To Difference Denominator Gap-change",shifts)
    out+=[f'Follow-up time {extra["wall"]:.2f} s including setup, peak {extra["peak"]/2**30:.2f} GiB. '
          f'Generation took {extra["times"]["slots"]:.2f} s for Slots and {extra["times"]["rest"]:.2f} s for Rest. '
          f'All {extra["unchanged_controls"]} prompts without the line matched their respective reference in each arm.', "",
          "[Results JSON](results.json) · [Exploratory JSON](scope-results.json) · [All source links and pairs](CASES.md) · [Reproduce](REPRODUCE.md)"]
    return "\n".join(out)


def catalog(panel,logs):
    follow=read("raw/scope.json")["answers"]
    out=["# Pinned projects and calls","",
         "Each link points to the original declaration. The experiments use normalized versions. "
         "For each block we present two permutations of the input with different correct results a and b. "
         "The two unrelated digits fill the slots when a or b is hidden. See [construction](SAMPLING.md) and "
         "[verification](REPRODUCE.md). The case order follows the locked panel."]
    cases=[]
    for s in panel["selected"]:
        r=panel["roster"][s["unit"]]
        url=f'https://github.com/{r["repo"]}/blob/{r["rev"]}/{quote(r["file"])}#L{r["line"]}'
        out+=["",f'## {s["cohort"]} · {r["family"]} · [{r["repo"]}]({url})',"",
              f'`{r["fn"]}` at `{r["rev"]}`']
        table(out,"Block Input-a a Input-b b Fillers",([b["id"],b["inputs"][0],b["answers"][0],
                b["inputs"][1],b["answers"][1],b["fillers"]]for b in s["blocks"]))
        for b in s["blocks"]:
            case=dict(b,repo=r["repo"],url=url,family=r["family"],group=s["cohort"],rows={})
            for i,k,o in variants(b):
                key=codeid(b,i,k,o)
                info=dict(key=key,slots=slots(b,k,o) if k!="base" else None)
                for m,log in logs.items():
                    raw=log["answers"][key]
                    info[m]=[[raw[a][0],parse(raw[a][0]),*[round(math.exp(raw[a][2][d]-raw[a][3]),8)
                             for d in (b["answers"][i],b["answers"][1-i])]] for a in ARMS]
                extra=follow[key]
                info["extra"]=[[extra[a][0],parse(extra[a][0]),*[round(math.exp(extra[a][2][d]-extra[a][3]),8)
                              for d in (b["answers"][i],b["answers"][1-i])]] for a in ("slots","rest")]
                case["rows"][str(i)+k+str(o)]=info
            cases.append(case)
    return "\n".join(out),cases


def render():
    check("protocol")
    check("forecasts")
    logs={m:read("raw/"+m+".json") for m in MODELS}
    res=read("results.json")
    md,cases=catalog(read("panel.json"),logs)
    summary={m:{g:res[m]["free"]["groups"][g] for g in ("A","B","AB")}for m in MODELS}
    payload=encode(dict(cases=cases,summary=summary)).decode().replace("<","\\u003c")
    html=(HOME/"template.html").read_text(encoding="utf8")
    require(html.count("@@DATA@@")==1,"template")
    return {"CASES.md":md,"TABLES.md":tables(res,logs),"explore.html":html.replace("@@DATA@@",payload)}


if __name__=="__main__":
    for name,body in render().items():
        data=(body.rstrip()+"\n").encode()
        path=HOME/name
        if "--check" in sys.argv:
            require(data==path.read_bytes(),name+" drift")
        else:
            path.write_bytes(data)
        print(name,len(data),"bytes")
