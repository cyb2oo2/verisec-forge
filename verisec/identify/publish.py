"""Build the ledger, aggregate tables and a self-contained evidence explorer."""
import sys
from urllib.parse import quote
from datetime import datetime, timezone
from common import read, ROOT, encode, require
from tasks import query, MODELS, VIEWS, owner
from theory import candidates
from archive import CASES
from witness import decision
from tracker import REPORTS
from score import cost

X=read("results.json")
A=read("audit.json")
C=read("controls.json")
S=read("sensitivity.json")
M=X["models"]
CAT=read("catalog.json")
J=read("adjudication.json")
T=read("executions.json")
R=read("tracker.json")


def table(header,rows):
    def line(items):
        return "| "+" | ".join(str(z).replace("|","\\|") for z in items)+" |"
    return "\n".join([line(header.split()),line(["---"]*len(header.split())),*map(line,rows)])


def names(keys):
    return ", ".join(keys) if keys else "—"


def split_rows():
    for split,levels in M["Q7"]["groups"].items():
        for tier,row in levels.items():
            yield [split,tier,row["n"],len(row["identified"]),row["shortlist"],row["random_expected"],names(row["identified"])]


def route_rows(tier):
    for m in MODELS:
        row=M[m]["groups"]["strict"][tier]
        for v in VIEWS:
            path=row["paths"][v]
            yield [m,v,*[len(path[t]) for t in ("sufficient","grounded","raw","defer","unresolved_defer","unanimous")],
                   names(path["grounded"])]


def cost_rows():
    for m in MODELS:
        for phase in ("rank","read","calibration","transfer"):
            b=cost(read(f"raw/{m}-{phase}.json"))
            yield [m,phase,b["tokens"],b["positions"],b["seconds"],b["load"],round(b["peak_bytes"]/2**30,3)]


def transfer_rows():
    def label(d):
        return "/".join(str(d.get(q,0)) for q in ("match","wrong","abstain"))
    for g in ("same","fresh"):
        a=A["models"]["Q7"]["counts"][g]
        for v in ("lookup","copy","substring"):
            yield [g,v,label(a[v] if v!="substring" else S["groups"][g]),"—","—","—"]
        for m,q in A["models"].items():
            r=q["counts"][g]
            yield [g,m,label(r["issue"]),label(r["none"]),len(r["gain"]),len(r["loss"])]


def tables():
    parts=["# Denominators and measurements",
        "One call per project. Main and confirmation include the possible extension. Strict is their pooled repair subset. Random is an expected count of sufficient pairs when drawing two records from twelve without replacement.",
        table("Split Tier N Identified In-shortlist Random Projects",split_rows())]
    for tier in ("explicit","extended"):
        parts += [f"## Strict nine · {tier}",
            "Counts over nine. Support and grounded require identification. Raw includes any agreement with the later answer. Unresolved-defer counts abstentions on cases unresolved by the full tier. Unanimous requires the same answer under all six permutations. Reference is best. Drop removes its last item. Model and mix use a learned reranker.",
            table("Reader View Support Grounded Raw Defer Unresolved-defer Unanimous Grounded-cases",route_rows(tier))]
    parts += ["## Hypothetical contracts · ten pairs",
        "Switch requires both property polarities. Strict adds missing and conflict. Binary suppresses abstention after inference on the same logits and is exploratory.",
        table("Reader Both-copy Both-polarities Missing Conflict Strict Binary",[
            [m,*[len(C[m][t]) for t in ("copy","switch","missing","conflict","strict")],
            len(A["models"][m]["force_binary_after_scoring"])] for m in MODELS]),
        "## External reports · exploratory",
        "Matched / wrong / abstain. Same uses reporter expectations. Fresh uses the first four differing new calls per report, checked against hand-coded properties. Gain and loss count changed agreement relative to no report. Static comparators receive the historical expected field.",
        table("Set Method With-report Without-report Gain Loss",transfer_rows()),
        table("Project Eligible-bodies Retained-report Created-UTC Cutoff-UTC",[
            [k,n,f"[#{REPORTS[k]}](https://github.com/{CASES[k]['repo']}/issues/{REPORTS[k]})" if k in REPORTS else "—",
             R[k]["records"][str(REPORTS[k])]["created"] if k in REPORTS else "—",
             datetime.fromtimestamp(R[k]["cutoff"],timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")] for k,n in A["issues"].items()]),
        table("Project Probes Changed-fail→pass Same-pass Same-fail",[
           [k,sum(c.values()),c["changed_failpass"],c["same_passpass"],c.get("same_failfail",0)] for k,c in A["properties"].items()]),
        "## Disjoint RGB grid",
        table("Revision N Negative-hue Failed Predicted-missed Other-failures Recovered Left New-failures",[
            [s,*[v[t] for t in ("n","negative","failures","predicted_missed","other_failures","recovered","remaining","introduced")]]
            for s,v in A["hue"].items()]),
        "## Local costs",
        "Synchronized batches include padding work. Tokens exclude padding, positions count label permutations. Seconds exclude loading, tokenization, data acquisition and analyst effort. GiB is peak allocated device memory.",
        table("Model Phase Tokens Positions Seconds Load-s GiB",cost_rows()),
        "Full per-view batches, token digests and scores are in [raw](raw). [Results](results.json) include all splits, routes and paired deltas. [Transfer](audit.json) and [surface checks](sensitivity.json) retain per-call outcomes."]
    return "\n\n".join(parts)+"\n"


def link(k,i):
    c=CAT[k][i]
    p=CASES[k]
    return f"https://github.com/{p['repo']}/blob/{p['base']}/{quote(c['path'])}#L{min(c['lines'])}-L{max(c['lines'])}"


def ledger():
    parts=["# All frozen calls", "Each link targets a specific commit. Brackets in source groups denote disjunction within a group. The numbered groups must all be covered. The hypothetical question can distinguish the values but cannot dictate the answer. Later tests are labels only."]
    explorer={}
    for k,p in CASES.items():
        rev=f"https://github.com/{p['repo']}/blob/"
        test=rev+p["change"]+"/"+quote(p["test"])+"#L"+str(J[k]["line"])
        base=rev+p["base"]+"/"+quote(p["unit"])
        after=rev+p["change"]+"/"+quote(p["unit"])
        values=[T[k][s]["returned"]["value"] for s in ("before","after")]
        n=T[k]["before"]["tests"]["prior"]["run"]
        parts += [f"## {k} · {p['split']} · {J[k]['kind']}",f"[Old code]({base}) · [Changed code]({after}) · [Later assertion]({test}) · {n} old checks per version",
                  "```text\n"+query(k)+"\n"+"\n".join(v+"  "+encode(y).decode() for v,y in zip(("old","new"),values))+"\n```",J[k]["note"]]
        entry=explorer[k]=dict(call=query(k),n=n,base=base,after=after,test=test,kind=J[k]["kind"],note=J[k]["note"],values=values)
        if k not in X["splits"]["all"]:
            continue
        d=decision(k)
        model=M["Q7"]["cases"][k]
        rule=d["rule"]
        links={i:link(k,i) for i in candidates(k)}
        levels={t:r["minimum"] for t,r in model["tiers"].items()}
        entry.update(rule=rule,links=links,levels=levels,question=d["hypothetical_discriminator"],
                     answers=d["predicate_by_revision"],models={})
        parts += [rule["claim"],"\n".join(str(j)+". "+" or ".join(f"[{i}]({links[i]})" for i in g)
                  for j,g in enumerate(rule["needs"],1)),
                  table("Layer Survivors Minimum First-minimum Count",[
                    [t,len(r["survivors"]),r["minimum"] or "—",names((r["witnesses"] or [[]])[0]),len(r["witnesses"])]
                    for t,r in model["tiers"].items()]),
                  "Additional yes/no question · "+entry["question"]+"? Old / new · "+str(entry["answers"]["before"])+" / "+str(entry["answers"]["after"])]
        logs=[]
        for m in MODELS:
            obj=M[m]["cases"][k]
            one=entry["models"][m]={}
            for v in VIEWS:
                ids=obj["picks"][v]
                vote=obj["views"][v]
                answer="defer" if vote["answer"]==2 else "new" if vote["answer"]==obj["target"] else "old"
                route=obj["tiers"]["explicit"]["route"].get(v,"—")
                one[v]=dict(ids=ids,answer=answer,agree=vote["agreement"],route=route,owner=owner(k,v))
                logs.append([m,v,answer,vote["agreement"],route,names([f"[{i}]({link(owner(k,v),i)})" for i in ids])])
        parts.append(table("Model View Answer Votes Route Records",logs))
    return "\n\n".join(parts)+"\n",explorer


if __name__=="__main__":
    cases,data=ledger()
    html=(ROOT/"template.html").read_text(encoding="utf-8").replace("__DATA__",encode(data).decode().replace("<","\\u003c"))
    for filename,content in {"CASES.md":cases,"TABLES.md":tables(),"explore.html":html}.items():
        if "--check" in sys.argv:
            require((ROOT/filename).read_bytes()==content.encode(),filename)
        else:
            (ROOT/filename).write_bytes(content.encode())
    print(len(data),"cases published or verified")
