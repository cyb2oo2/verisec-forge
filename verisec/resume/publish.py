"""Create all tables, upstream credits and a self-contained intervention viewer."""
from urllib.parse import quote
from score import *
from supplement import compute_audit


def table(head,rows):
    def line(r):
        return "| "+" | ".join(map(str,r))+" |"
    fields=head.split()
    return "\n".join([line(fields),line(["---"]*len(fields)),*map(line,rows)])


def models(results,extra):
    z={m+"/"+r:v for m,log in results.items()for r,v in log.items()}
    z["Q7/single"]=extra["single"]["open"]
    for m,d in extra["decoding"].items():
        for a,k in d["arms"].items():
            z[m+"/paired-"+a]=k["current"]
    return z


def credits(p):
    out=["# All source pins and interventions","[Protocol](PROTOCOL.md) · [Results](TABLES.md) · [Rebuild](REPRODUCE.md)",
         "Each implementation belongs to the linked upstream author. The bounded problem specifications, intervention "
         "selection, prompt transformations and analysis are verisec contributions. No reported defect. "
         "Append either tail to either prefix. The two prefixes reach the two settings in the listed order. "
         "The returns correspond to those settings. The original variable name precedes its normalized alias."]
    for row in p["selected"]:
        m=p["roster"][row["unit"]]
        out.extend([f"## {row['group']} · {m['family']} · {row['unit']}",
                    f"[{m['repo']}]({url(m)}) · `{m['fn']}` at line {m['line']}"])
        trace=read("trajectories.json")
        out.append(table("Block Variable Prefixes States Active-tail Returns Quiet-tail Returns",(
            [b["id"],f"`{b['var']}` → `{trace[b['id']]['slot']}`",b["prefixes"],b["states"],b["tails"][0],b["truth"][0],
             b["tails"][1],b["truth"][1]] for b in row["blocks"])))
    return "\n\n".join(out)


def url(m):
    return f"https://github.com/{m['repo']}/blob/{m['rev']}/{quote(m['file'])}#L{m['line']}"


def cell(k,d):
    x,y=d["active"],d["quiet"]
    return [k,x["n"],x["switch"],y["switch"],d["selective"],x["exact"],x["reverse"],y["exact"],d["all4"],
            x["hits"]+y["hits"],x["invalid"]+y["invalid"]]


def tables(results,extra):
    allruns=models(results,extra)
    cols="Arm N Active-Δ Quiet-Δ Selective Both-active Reversed Both-quiet All-four Hits Invalid"
    main=list(allruns.items())[:6]
    out=["# Intervention results and costs",
         "Q7 and Q1 are Qwen2.5-Coder 7B and 1.5B Instruct. DS is DeepSeek-Coder 1.3B Instruct. "
         "Open is the strict free answer. Digits selects the highest raw first-step logit among ten digits, "
         "before logit processors. Each setting retains all calls. [Preregistered design](PROTOCOL.md) · "
         "[Raw forecasts](raw) · [Detailed scores](results.json) · [Source credits](CASES.md)",
         "## Primary readers and gates",
         "Copy, arithmetic and write each have 20 items. The gate also requires sufficient valid intervention pairs. "
         "The last column requires all criteria in both cohorts. Only Q7/open was primary.",
         table("Reader Copy Math Write Valid/60 Gate Replicated",(
             [m,*[z["checks"][v]for v in ("copy","math","write","valid")],z["gate"],z["replicated"]]for m,z in main)),
         "## Owner-level comparison",
         "Each cohort has 16 projects with 64 matched full comparisons. D is active switches minus quiet switches "
         "in live, less the analogous difference under dead writes. Divide by 64 for a rate. "
         "Guard D uses the unreachable branch instead. The reference tail enumerates all 65,536 owner sign assignments.",
         table("Reader Cohort Live-active Live-quiet Dead-active Dead-quiet D Guard-D Tail Exact-active Reversed All-four",(
            [m,g,*[v["arms"][a][t]["switch"] for a in ("live","dead")for t in ("active","quiet")],
             v["contrast"],v["guard_contrast"],round(v["tail"],6),v["arms"]["live"]["active"]["exact"],
             v["arms"]["live"]["active"]["reverse"],v["arms"]["live"]["all4"]]
            for m,z in main for g in "AB" for v in [z["groups"][g]])),
         "## How to read a four-call comparison",
         "N counts two-setting contrasts paired across two tails. There are 4N individual calls. Δ counts valid changes. "
         "Selective requires a change on the active tail and two identical valid answers on the quiet tail, even if wrong. "
         "Both requires correct numerical answers under both settings. Reversed exchanges the two active answers. "
         "All four also requires exact quiet answers. Hits and invalid are individual counts. "
         "For dead and guard the true return stays fixed when the digit changes in both contexts. "
         "An invalid answer is never a switch. Read that column together with coverage."]
    for m,z in main:
        arms=z["groups"]["AB"]["arms"]
        out.extend(["### "+m,table(cols,(cell(k,arms[k]) for k in LANES))])
    base=results["Q7"]["open"]["groups"]["AB"]
    out.extend(["## Fixed reference rules for live prompts",
                "Copy emits the written numeral. Ignore knows the original result and carries it forward. "
                "Shift also knows the true original local and adds the signed change in the local to the original return. "
                "Only copying is unaided. Interpreter outcomes supply the reference labels.",
                table(cols,(cell(k,base["arms"][k]) for k in ("copy","ignore","shift","executor"))),
                "## True and changed checkpoints",
                "Gains and losses compare a truthful write with the original implementation. "
                "Alternate uses the edited program's return. Old-on-change and Right-on-change cover "
                "128 alternative writes with a true return change. Copies counts exact returns of the written digit among 512 live prompts.",
                table("Reader N Original Truthful Gains Losses Alternate Old-on-change Right-on-change Copies",(
                    [m,*[z["groups"]["AB"]["extra"][a]for a in ("n","natural","truthful","gained","lost","alternative",
                     "retained_on_change","changed_correct","copies")]] for m,z in main)),
                "## Q7 open by family",
                table(cols,(cell(k,v["arms"]["live"]) for k,v in base["families"].items())),
                "## Main inference cost",
                "One RTX 4070 Ti, NF4 and BF16, identical generation budget. Input and generated counts exclude padding. "
                "Total seconds include loading, token preparation and generation. CPU screening and replay are separate.",
                table("Run Input Generated Padded-input Setup-s Total-s GiB",(
                    [path,sum(v[0]for v in l["prompts"].values()),sum(len(v[1])for v in l["answers"].values()),
                     l["padded"],round(l["setup"],2),round(l["wall"],2),round(l["peak"]/2**30,2)]
                    for path in ["raw/Q7","raw/Q1","raw/DS","single/Q7"] for l in [read(path+".json")])),
                "## Single-prompt stability",
                "The [stability check](STABILITY.md) uses the same 2,108 prompts, including calibration. "
                "No new independent units. Recovered and lost are relative to the batched run.",
                table("Reader Changed Recovered Lost A-D B-D All-four/128 Replicated",(
                    [a,*[z["changes"][v]for v in ("changed","recovered","lost")],
                     *[z["groups"][g]["contrast"]for g in "AB"],z["groups"]["AB"]["arms"]["live"]["all4"],z["replicated"]]
                    for a,z in extra["single"].items())),
                "## Exploratory decoding audit",
                "[Separate plan after main scoring](DECODING.md). Both settings explicitly replayed. "
                "Replayed counts exact text agreement between explicit 1.1 and the original run. "
                "Raw mismatch counts first-digit answers at 1.1 that differ from the highest raw digit logit. "
                "Changed compares decoded text at 1.1 and 1.0.",
                table("Model Study N Replayed Digit-first Raw-mismatch Changed",(
                    [m,name,*[d[a]for a in ("n","replayed","digit_first","raw_mismatch","changed_text")]]
                    for m,z in extra["decoding"].items()for name,d in z["checks"].items())),
                "Present and absent refer to whether the correct answer token appears anywhere in the prompt. "
                "These strata differ in difficulty. Only the penalty intervention within a prompt is controlled.",
                table("Model Token N Correct-1.1 Correct-1.0 Recovered Lost Changed-integer",(
                    [m,name,*[d[a]for a in ("n","native","neutral","recovered","lost","changed")]]
                    for m,z in extra["decoding"].items() for name,d in z["impact"].items())),
                table("Run Gate Cohort Active/64 Quiet/64 D Tail Both-active All-four",(
                    [m,z["gate"],g,v["arms"]["live"]["active"]["switch"],v["arms"]["live"]["quiet"]["switch"],v["contrast"],
                     round(v["tail"],6),v["arms"]["live"]["active"]["exact"],v["arms"]["live"]["all4"]]
                    for m,z in allruns.items()if "paired" in m for g in "AB"for v in [z["groups"][g]])),
                "Earlier trace study with 96 held-out calls. Each word decision and integer prediction comes from a separate question.",
                table("Model Penalty Verdict Return Joint Valid Conflict First Second Last",(
                    [m,a,*[v["earlier"][k]for k in ("verdict","value","joint","valid","conflict","first","second","last")]]
                    for m,z in extra["decoding"].items()for a,v in z["arms"].items())),
                "Additional paired GPU time in seconds across both studies, including preparation and both settings.",
                table("Model Seconds",([m,round(v["wall"],2)]for m,v in extra["decoding"].items()))])
    return "\n\n".join(out)


def browser(p,results,extra):
    arms={}
    for m in MODELS:
        log=read("raw/"+m+".json")
        for a in ("open","digits"):
            vals=readout(log,a)
            arms[m+"/"+a]={k:[v,log["answers"][k][0]] for k,v in vals.items()}
    for m in ("Q7","Q1"):
        log=read("paired/"+m+".json")["tasks"]["resume"]["records"]
        arms[m+"/paired-1.0"]={k:[parse(v["1.0"][0]),v["1.0"][0]]for k,v in log.items()}
    summary={m:dict(gate=v["gate"],stats={a:cell(a,v["groups"]["AB"]["arms"][a])for a in LANES})
             for m,v in models(results,extra).items()if m in arms}
    tr=read("trajectories.json")
    blocks=[]
    for s in p["selected"]:
        m=p["roster"][s["unit"]]
        for b in s["blocks"]:
            keys={",".join(map(str,key)):uid(b,key) for key,y in cells(b)}
            blocks.append(dict(**b,**tr[b["id"]],group=s["group"],family=m["family"],url=url(m),repo=m["repo"],
                               answers={r:{k:d[v]for k,v in keys.items()}for r,d in arms.items()}))
    data=encode(dict(stats=summary,blocks=blocks)).decode().replace("<","\\u003c")
    template=(HOME/"template.html").read_text(encoding="utf8")
    require(template.count("__DATA__")==1,"viewer")
    return template.replace("__DATA__",data)


def store(path,s):
    data=(s.rstrip()+"\n").encode()
    dest=HOME/path
    if "--check" in sys.argv:
        require(dest.read_bytes()==data,"changed "+path)
    else:
        dest.write_bytes(data)


if __name__=="__main__":
    p=read("panel.json")
    results=read("results.json")
    extra=compute_audit()
    require(extra==read("audit.json"),"supplement drift")
    store("CASES.md",credits(p))
    store("TABLES.md",tables(results,extra))
    store("explore.html",browser(p,results,extra))
    print("Verified tables, 32 source links and 64 interactive blocks.")
