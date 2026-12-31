"""Deterministic report, source index and fully local case browser. Standard library only."""
from urllib.parse import quote
from domain import DOMAIN
from common import *
from diagnostics import diagnostics
from single import compare


def table(head,rows):
    def line(row):
        return "| "+" | ".join(map(str,row))+" |"
    return "\n".join([line(head.split()),line(["---"]*len(head.split())),*map(line,rows)])


def tables(results,extra,solo):
    out=["# Full tables · Python execution study",
         "Q7 = Qwen2.5-Coder 7B. Q1 = Qwen2.5-Coder 1.5B. DS = DeepSeek-Coder 1.3B. "
         "All are instruction checkpoints. [Protocol](PROTOCOL.md) · [Sources](CASES.md) · [Audit](REPRODUCE.md)",
         "## Calibration before interpreting comparisons",
         "All three requirements must pass. Copy ≥11/12, one-step addition ≥18/24 and valid ≥32/36. "
         "Keep failed measurements for diagnosis. Numeric checks calibrate integer formatting and easy arithmetic, not program tracing.",
         table("Model Channel Copy/12 Addition/24 Valid/36 Gate",(
             [m,a,d["copy"]["correct"],d["arithmetic"]["correct"],sum(d[g]["valid"] for g in ("copy","arithmetic")),
              "pass" if d["gate"] else "fail"] for m,z in results.items() for a,d in z["gates"].items())),
         "## Decisions",
         "Each row covers 96 test calls. Swap the correct labels by exchanging one axis of every block. "
         "Invalid answers count for neither side. Yes and No columns count correct decisions on 48 of each. "
         "All four requires a complete block. Tail flips the contrast signs of 12 project pairs exhaustively. "
         "Given rows disclose the true return. Numeric gate compares the separately generated integer against the claim. "
         "Three quarters is primary. All other depths are diagnostics."]
    for m,z in results.items():
        out.extend(["### "+m,table("Channel Correct Swapped Invalid True-Yes True-No All-four/24 Tail",(
            [a,d["correct"],d["swapped"],d["invalid"],d["yes"],d["no"],d["all4"],round(d["tail"],6)]
            for a,d in z["paired"].items()))])
    cols=sorted(results["Q7"]["paired"]["free"]["families"])
    out.extend(["## Functional family breakdown",
        "Correct / total. Each project contributes four calls. Family counts can be small.",
        table("Model Channel "+" ".join(cols),(
            [m,a]+["%s/%s"%tuple(z["paired"][a]["families"][t]) for t in cols]
            for m,z in results.items() for a in ("free","sequence","numeric_gate","three_quarters","text"))),
        "## Probe sensitivity and paired changes",
        "512 whole training pair sign masks on the primary verdict probe. Tail uses add-one smoothing.",
        table("Model Observed Mean Minimum Maximum Tail",(
            [m,z["paired"]["three_quarters"]["correct"],round(z["null"]["mean"],3),z["null"]["min"],
             z["null"]["max"],round(z["null"]["tail"],5)] for m,z in results.items())),
        "The reference is the free verdict unless named. Value to probe compares integer accuracy. Both includes only joint successes.",
        table("Model Alternative Recovered Lost Both",([m,a,d["recover"],d["lose"],d["both"]]
             for m,z in results.items() for a,d in z["gaps"].items())),
        "## Open integers and loop observations",
        "Each cell reports exact / invalid. Denominator 96 except for the 88 calls whose return digit appeared in training. "
        "The restricted column uses the primary numeric probe. The final observation equals the return in 94 calls.",
        table("Model First Second Final Return ¼ ½ ¾ Last-layer ¾-seen",(
           [m]+[str(d["correct"])+" / "+str(d["invalid"]) for d in list(z["timeline"].values())+
                 [z["values"][a] for a in ("value","quarter","half","three_quarters","last","seen_only")]]
           for m,z in results.items())),
        "Earliest disagreement in diagnostic order across separate prompts. Counts include invalid responses in parentheses.",
        table("Model First Second Final Return All-correct",(
           [m]+[str(d.get(a,0)+d.get(a+"_invalid",0))+" ("+str(d.get(a+"_invalid",0))+")"
                for a in ("first","second","last","value")]+[d.get("none",0)]
           for m,z in results.items() for d in [z["first_disagreement"]]))])
    out.extend(["## Local inference cost",
        "Seconds on one RTX 4070 Ti, including setup in total. Peak allocated GPU memory in GiB. "
        "480 pre-answer embeddings, 936 free generations and 744 teacher-forced paths per model. "
        "Pass times cover different workloads. Source screening, CPU probe fitting and the extra run below are excluded.",
        table("Model Setup Hidden Free Candidates Total GiB",(
            [m,round(read("raw/"+m+".json")["setup"],2)]+[round(z["times"][a]["elapsed"],2) for a in ("hidden","open","sequence")]
            +[round(z["wall"],2),round(z["peak"]/2**30,2)] for m,z in results.items())),
        "## Exploratory checks added after scoring",
        f"The modal training return is {extra['constant']}. Always predicting it gives {extra['hits']}/96 on the test set.",
        "Compare the mean Yes-minus-No score on the two true cells with the two false cells per block. "
        "This removes any purely additive row and column effects. Positive means a higher mean on true cells. "
        "Separated requires both true scores to exceed both false scores. Pair signs pool the two blocks. "
        "A new threshold is never fitted. Given uses the interpreter result.",
        table("Model Scores Positive/24 Ties Separated/24 Positive/12 Pair-ties",(
           [m,a,d["wins"],d["ties"],d["separated"],d["positive_pairs"],d["tied_pairs"]]
           for m,z in extra["models"].items() for a,d in z["continuous"].items())),
        "Consistency across separately asked questions. Compare each verdict with the claim checked against the corresponding "
        "predicted integer. Binary and number probes go together. Numeric gate is consistent by construction. "
        "Both right means correct verdict and exact value. A contradiction requires two valid answers.",
        table("Model Channel Yes Both-valid Contradictions Both-right",(
           [m,a,d["yes"],d.get("valid",0),d.get("contradict",0),d["both"]]
           for m,z in extra["models"].items() for a,d in z["consistency"].items())),
        "### Q7 repeated with one prompt per batch",
        f"Independent inference using the reconstructed packet, same questions, no padding. "
        f"{solo['wall']:.2f} s and {solo['peak']/2**30:.2f} GiB. "
        f"{solo['contradictions']} word/number contradictions. The primary evaluation is unchanged.",
        table("Channel Original-correct Single-correct Answer-changes",([a,*v] for a,v in solo["comparison"].items()))])
    return "\n\n".join(out)


def panels(results):
    f=read("frame.json")
    q=read("catalog.json")
    raw={m:read("raw/"+m+".json") for m in MODELS}
    records=[]
    index=["# Upstream authors, pinned source lines and all crossed calls",
           "The linked implementations belong to their respective authors. This project contributed the sampling, "
           "bounded specifications, crossed tests, model measurements and analysis. "
           "These are studies of function behavior, with no allegation of defects. "
           "Each source link goes to the original revision. [Transformation](mine.py) · [Registry](frame.json) · [Call IDs](catalog.json)",
           "Read each row as program A first and B second. Each return pair follows the input order x then y. "
           "Both programs receive the same claim for both inputs."]
    def author(k):
        r=f["roster"][k]
        return dict(repo=r["repo"],family=r["family"],watch=r["watch"],
                    url=f"https://github.com/{r['repo']}/blob/{r['rev']}/{quote(r['file'])}#L{r['line']}")
    for pair in f["pairs"]:
        authors=[author(u) for u in pair["units"]]
        index+=["## "+pair["split"]+" · "+pair["id"]]
        for name,r in zip("AB",authors):
            index+=[f"{name} · [{r['repo']}]({r['url']}) · {r['family']} · `{r['watch']}`"]
        rows=[]
        for block in pair["blocks"]:
            xy=[list(DOMAIN[i]) for i in block["calls"]]
            cells=[]
            for u in pair["units"]:
                for i in block["calls"]:
                    k=sha(["case",u,i])[:15]
                    c=q["cases"][k]
                    require(c["block"]==block["id"],"block index")
                    cell=dict(id=k,result=c["result"],states=c["states"],answer=c["answer"])
                    if pair["split"]=="test":
                        for m in MODELS:
                            v=results[m]["trials"][k]
                            t=raw[m]
                            scores=t["scores"][c["ids"]["verdict"]]
                            cell[m]=dict(**v,raw={a:t["free"][tid][0] for a,tid in c["ids"].items()},
                                         lp=[round(sum(g),4) for g in scores])
                    cells.append(cell)
            rows.append([block["id"],*xy,block["claim"],[c["result"] for c in cells[:2]],[c["result"] for c in cells[2:]]])
            if pair["split"]=="test":
                records.append(dict(id=block["id"],claim=block["claim"],inputs=xy,authors=authors,cells=cells))
        index+=[table("Block x y Claim A B",rows)]
    return "\n\n".join(index),records


def write(name,s):
    b=(s.rstrip()+"\n").encode()
    if "--check" in sys.argv:
        require((ROOT/name).read_bytes()==b,name+" drift")
    else:
        (ROOT/name).write_bytes(b)


if __name__=="__main__":
    results=read("results.json")
    diag=diagnostics()
    solo=compare()
    require(diag==read("diagnostics.json") and solo==read("single/summary.json"),"exploratory audit")
    cases,records=panels(results)
    require(len(records)==24,"browser coverage")
    write("CASES.md",cases)
    write("TABLES.md",tables(results,diag,solo))
    stats={m:dict(gates={k:v["gate"] for k,v in z["gates"].items()},
                  scores={k:[v["correct"],v["all4"],v["invalid"]] for k,v in z["paired"].items()})
           for m,z in results.items()}
    js=encode(dict(blocks=records,stats=stats)).decode().replace("<","\\u003c")
    template=(ROOT/"template.html").read_text(encoding="utf-8")
    require(template.count("__DATA__")==1,"template")
    write("explore.html",template.replace("__DATA__",js))
    print("Tables, pinned credit links and 96 call records verified.")
