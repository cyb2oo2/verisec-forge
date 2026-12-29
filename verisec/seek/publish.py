"""Build static source attributions, budget tables and a standalone, offline inspector."""
import sys
from urllib.parse import quote
from diagnose import decision
from score import *

meta=read("frame.json")
results=read("results.json")
out=read("returns.json")
diag=read("diagnostics.json")
app=read("appendix.json")
U="https://github.com/"

def url(p,t="b",file=None,line=None):
    return U+p["repo"]+"/blob/"+p[t]+"/"+quote(file or p["file"])+"#L"+str(line or p["line"])

def name(k):
    p=meta[k]
    return "["+p["repo"]+"]("+url(p)+")"

def render(f,text):
    path=ROOT/f
    data=(text.strip()+"\n").encode()
    if "--check" in sys.argv:require(path.read_bytes()==data,f+" drift")
    else:path.write_bytes(data)

def sources():
    lines=["# Sources and the smallest counterexamples",
        "", "Credit for all upstream implementations and changes belongs to their authors. Links give the exact files and commits. Evidence here comes from the verisec replay. Each witness is first by length, then lexicographic order, chosen by the auditor after all forecasts. No model receives credit for it. The last column lists the first hit at or before four for Q7 in order of full code, signature, scrambled lines, random, boundary, static. A dash is a miss.",
        "", "| ID | Original project | Function | Group | Status | Later change | Failures / 360 | Input → actual (expected) | First hits |",
        "|---|---|---|---|---|---|---:|---|---|"]
    for k,p in meta.items():
        change=("["+p["c"][:8]+"]("+U+p["repo"]+"/commit/"+p["c"]+")") if "c" in p else "—"
        row=results["Q7"]["cases"][k]
        witness="—"
        hits="—"
        if row["status"]=="ordinary":
            hits=" ".join(str(row["arms"][a]["first"] or "-") for a in ARMS)
            if row["failures"]:
                x,y=next((x,y) for x,y in zip(DOMAIN,out[k]) if sorted(x)!=y)
                witness=f"`{dec(x)} → {dec(y)} ({dec(oracle(x))})`"
        lines.append(f'| `{k}` | {name(k)} | {p["fn"]} | {p["group"]} | {p["role"]} | {change} | {row.get("failures","excluded")} | {witness} | {hits} |')
    lines+=["","## Upstream test cross-check after unblinding","",
        "Run only the named Test function plus its comparison helper against each isolated function closure. The author test inputs can be outside our 360. bb means old test against old code, bc old test against new code, cb new test against old code, cc new test against new code. A passing test on the parent can still be incomplete. This audit never enters selection.",
        "","| Project | Test | bb | bc | cb | cc |","|---|---|---|---|---|---|"]
    for k,info in app["tests"].items():
        rows=info["tests"]
        links=" / ".join("["+t+"]("+url(meta[k],t,info["file"],v["line"])+")" for t,v in rows.items())
        values=["pass" if rows[i]["passes"][j] else "fail" for i in "bc" for j in "bc"]
        lines.append("| "+" | ".join([name(k),links]+values)+" |")
    lines+=["","One additional held-out declaration relied on package storage omitted by extraction. The primary result remains unsupported. Restoring only the original array and scratch storage produced 0/360 disagreements in both orders. See [appendix](appendix.json).",
            "", "For temporal evidence consult the [public freeze](SEAL.md) and [dated observations](followup.json). All twelve snapshots remain censored for a later confirmed fix."]
    render("CASES.md","\n".join(lines))

def tables():
    lines=["# Results by intervention and budget","",
           "Each cell counts owners. Prefixes 1–4 give cumulative first hits. Exact means the expected value is right at that hit. Reports also need a matching citation, with B allowed to cite the entire contract. Raw FP counts ordinary controls with at least one unsupported alarm before verification. Checked FP is zero by the definition of the verifier. Slots stop on first hit. Calls omit duplicates. Withheld counts question marks among distinct calls. The last three selectors need no model to find a trigger. Their expected values and citations below use the same reader as the first three.",
           "", "Main and confirmation are subsets of history. The three message fixes and two inferred transitions are also subsets of history. Do not add overlapping strata. Left-out executions are excluded from all normal-return metrics."]
    for m in MODELS:
        lines+=["","## "+m,"","| Subset (+ / − / excluded) | Policy | 1 | 2 | 3 | 4 | Exact | Reports | Raw FP | Slots | Calls | Withheld |",
                "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for label in ("history","message fix","inferred","equivalent","main","confirm","current"):
            r=results[m]["groups"][label]
            for a in ARMS:
                v=r["arms"][a]
                xs=[f'{label} ({r["pos"]}/{r["neg"]}/{r["excluded"]})',a,*v["curve"],
                    *[v[z] for z in ("exact","reports","fp","charged","used","refused")]]
                lines.append("| "+" | ".join(map(str,xs))+" |")
            if r["pos"]:
                lines.append("| Expected | uniform | "+" | ".join(f'{x:.3f}' for x in r["uniform_expected"])+" | — | — | — | — | — | — |")
        lines+=["","| Subset | Unique to code vs union | Lost vs union | Code vs signature only (+/−) | Free valid / hit / report | Rule pre / post / faithful / verified |",
            "|---|---:|---:|---|---|---|"]
        for label,r in results[m]["groups"].items():
            free=r["free"]
            rule=r["rule"]
            lines.append(f'| {label} | {len(r["added"])} | {len(r["lost"])} | {len(r["code_over_mask"])}/{len(r["mask_over_code"])} | {free["accepted"]}/{free["hits"]}/{free["reports"]} | {rule["initial"]}/{rule["final"]}/{rule["faithful"]}/{rule["verified"]} |')
    lines+=["","## Resource use for all 29 owners","",
        "Full four-slot lanes were precomputed, even after the first counterexample. Selection costs and rule/JSON diagnostics are separate. Matched time is for all six channels together. Wall time includes loading and overhead. Per-channel padded cost is identical within each model. The three fixed inputs policies use 638, 609 and 669 forced tokens per channel respectively, counted inside the 1,508 decoding positions. Clock values are observations from one machine.",
        "","| Model | Padded per lane | Steps per lane | Load s | Six lanes s | JSON s | Rules s | Revision s | Wall s | Peak GiB | Paired audit wall s |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for m in MODELS:
        d=results[m]["cost"]
        a=d["arms"]["code"]
        nums=[d["load"],*(d["elapsed"][i] for i in ("matched","free","rule","revise")),d["wall"],d["peak"]/2**30,read("paired/"+m+".json")["wall"]]
        lines.append(f'| {m} | {a["padded"]} | {a["generated"]} | '+" | ".join(f'{x:.2f}' for x in nums)+" |")
    e=read("execution.json")
    lines+=["",f'All non-neural selectors together took {sum(e["static"].values()):.4f} s with shared caching. The instrumented auditor took {e["native"]:.3f} s including builds and retries. Executing 45 independent binaries took {sum(e["direct"].values()):.3f} s including process launch, excluding compilation. These are full-panel checks, not interactive per-query latencies.',
        "", "## Secondary analysis only","",
        "The same proposed x and y are kept. Letters give O/M/B/? in that order. Drift compares the original generation with the split replay in a different batch. Ties use the lower vocabulary ID. The paired contrast uses the very same pass for both encodings. Exact clause requires naming exactly the violated set.",
        "", "| Model | Lane | N | Split | Canonical | Changed | Ties split / canonical | Drift |",
        "|---|---|---:|---|---|---:|---|---:|"]
    for m,d in diag.items():
        for key in ("code","all"):
            v=d[key]
            counts=["/".join(str(j[x]) for x in "OMB?") for j in v["letters"]]
            lines.append(f'| {m} | {key} | {v["n"]} | {counts[1]} | {counts[2]} | {v["changed"]} | {v["ties"][0]} / {v["ties"][1]} | {v["drift"]} |')
    lines+=["", "| Model | Subset | Arm | Canonical reports | Exact clause | Raw FP | Withheld |","|---|---|---|---:|---:|---:|---:|"]
    for m,d in diag.items():
        for key in ("history","current"):
            for a,v in d[key]["canonical"].items():
                lines.append(f'| {m} | {key} | {a} | {len(v["reports"])} | {len(v["exact_clause"])} | {len(v["fp"])} | {v["refuses"]} |')
    lines+=["", "## Reassigning full-code probes","",
            "Assign different donor owners to all positive targets, without replacement, allowing the original pairing. Donor owners can have repeated sequences. Every assignment has equal weight. The histograms count assignments at 0, 1, … hits. This descriptive sensitivity check reuses the same programs.",
            "", "| Model | Group | Budget | Own | Reassigned mean | Histogram |","|---|---|---:|---:|---:|---|"]
    for m,d in diag.items():
        for label in ("history","current"):
            for i,b in enumerate(d[label]["transfer"]["by_budget"]):
                lines.append(f'| {m} | {label} | {i+1} | {b["own"]} | {b["mean"]:.3f} | {b["hist"]} |')
    render("TABLES.md","\n".join(lines))

def explorer():
    d=dict(frame={k:dict(repo=p["repo"],fn=p["fn"],group=p["group"],role=p["role"],url=url(p),rev=p["b"][:8]) for k,p in meta.items()},
           inputs=DOMAIN,outputs=out,models={})
    for m in MODELS:
        log=read("raw/"+m+".json")
        paired=read("paired/"+m+".json")
        d["models"][m]={k:{a:[[r["wire"].rstrip("/"),decision(paired,paired["rows"][k][a][i],"canonical")[0]]
                            for i,r in enumerate(z)] for a,z in row.items()} for k,row in log["search"].items()}
    html=(ROOT/"template.html").read_text(encoding="utf-8")
    render("explore.html",html.replace("__PANEL__",json.dumps(d,ensure_ascii=False,separators=(",",":")).replace("<","\\u003c")))

if __name__=="__main__":
    sources()
    tables()
    explorer()
    print("Source register, tables and interactive replay verified." if "--check" in sys.argv else "Generated sources, tables and replay.")
