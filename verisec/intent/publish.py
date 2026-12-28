"""Deterministic tables and a self-contained case explorer. No network."""
import argparse
import html
import json
from common import ROOT, read, require
from evidence import CASES
from score import MODELS
from clock_check import summarize

RESULTS=read("results.json")
ALL=RESULTS["groups"]["all"]
D=read("diagnostics.json")
OBS=read("observations.json")
J=read("adjudication.json")
W=read("witnesses.json")
GROUP={k:g for g,lst in RESULTS["split"].items() for k in lst}
NAMES=dict(text="TF-IDF retrieval",static="Static induction",expert="Human rules",rules="Static + human",
           Q7="Qwen Coder 7B",Q1="Qwen Coder 1.5B",DS="DeepSeek Coder 1.3B",
           interface="7B interface",unrelated="7B mismatched",hybrid="Static + gated 7B",union="Static + human + gated 7B")


def link(p,e):
    a,b=e["lines"]
    return f"https://github.com/{p['repo']}/blob/{p['base']}/{e['path']}#L{a}-L{b}"


def table(head, rows):
    return "\n".join("| "+" | ".join(str(t).replace("|","&#124;") for t in cells)+" |" for cells in [head,["---"]*len(head),*rows])


def frac(n,d):
    return f"{n}/{d}"


def tables():
    parts=["# Intent recovery · measured results", "[Report](README.md) · [All cases](CASES.md) · [Scoring](score.py)",
           "## Direct historical repairs", "Raw alarms include checks which also reject the correction. A paired hit rejects the old value and passes the new one. Clean also requires an available stable control and no stable alarm on that project. Misses include abstentions and invalid generations."]
    rows=[]
    for m,name in NAMES.items():
        z=ALL["policies"][m]
        rows.append([name, len(z["raw"]),frac(len(z["hits"]),z["n"]),len(z["clean"]),frac(z["misses"],z["n"]),
                     *[len(RESULTS["groups"][g]["policies"][m]["hits"]) for g in RESULTS["split"]],
                     frac(len(D["policies"][m]["wide"]),len(D["wide"]))])
    parts.append(table(["Policy","Raw","Paired","Clean","Misses","Main / 1","Confirm / 1","Broad*"],rows))
    parts.append("*Broad is a stress test including every normal-before historical projection, even disputed policy changes and indirect helpers. These six do not constitute six verified bugs. The only raw paired hit is a retrieval collision. No model gains a paired detection even before the grounding requirement. The clean sign test has no discordant pairs and cannot distinguish methods.")
    parts.append("## Negative controls and coverage")
    rows=[]
    for m,name in NAMES.items():
        c=ALL["policies"][m]["counts"]
        z=D["policies"][m]
        rows.append([name,frac(z["eligible_fixed_alarms"],2),z["eligible_fixed_covered"],
            frac(c["fixed_alarm"],c["fixed"]),c["fixed_covered"],frac(c["stable_alarm"],c["stable"]),
            c["stable_covered"],frac(c["stable_alarm"],c["stable_covered"]) if c["stable_covered"] else "undefined"])
    parts += [table(["Policy","Direct fixed alarms","Decided / 2","All history after","Decided / 13","Stable alarms",
                    "Decided / 144","Stable alarms per decision"],rows),
              "The two direct corrections are the most relevant controls. The 13 corrected projections have heterogeneous scope. The 144 stable calls are unchanged normal observations, not audited specifications. Stable alarm rate is a warning diagnostic. No decision is neither a pass nor a false alarm. Q7 and the hybrid did not decide either direct correction. Automated induction and the hybrid have identical votes on all 324 recorded calls.",
              "## Proposal quality and measured local cost"]
    rows=[]
    for model,entry in D["models"].items():
        for view,log in entry["views"].items():
            c=log["status"]
            rows.append([model,view,log["calls"],c.get("valid",0),c.get("abstain",0),c.get("citation",0),
                         c.get("invalid",0)+c.get("format",0),log["tokens_in"],log["tokens_out"],f'{log["seconds"]:.2f}'])
    parts.extend([table(["Model","Evidence","Calls","Parsed","?","Bad cite","Other invalid","Input tokens","Generated","Seconds"],rows),
        "Same target calls for all methods. Greedy local NF4 on RTX 4070 Ti. Seconds include prompt encoding and synchronized batched generation. Different token counts and hardware time are not matched. Once-per-model load seconds and peak allocated GiB follow.",
        table(["Model","Load s","Peak GiB"],[[m,round(c["load"],2),round(c["memory"]/2**30,2)] for m,c in D["models"].items()])])
    costs=read("cost.json")
    parts.extend([f'The primary paired calls consumed {D["ns"]/1e6:.2f} ms inside target functions, including generator materialization. Excludes dependencies, adapter construction, test replay, review, inference and diagnostics. The following hot CPU timings are medians of 31 passes over the {costs["rows"]} normal observations, excluding generation and human labor. Anchor validation for all gated contracts took {costs["gate"]["median_ns"]/1e6:.3f} ms.',
        table(["Host checks","Median ms"],[[NAMES[k],f'{v["median_ns"]/1e6:.3f}'] for k,v in costs["checks"].items()]),
        "## Additional single-span 7B diagnostic"])
    q=D["probe"]
    parts.append(f'{q["cost"]["calls"]} extra attempts. {q["status"]["valid"]} parsed expressions, {len(q["grounded"])} judged supported and one paired hit with no supporting bound. No clean hit. Across all proposals OR-ed by project, {q["controls"]["stable_alarm"]}/144 stable alarms and {q["controls"]["fixed_alarm"]}/13 post-change alarms. {q["cost"]["tokens_in"]} input tokens and {q["cost"]["tokens_out"]} generated. {q["cost"]["seconds"]:.2f} seconds plus {q["cost"]["load"]:.2f} to load. The support audit preceded test disclosure.')
    parts.extend(["## Post-hoc falsification",
        "A stopped 71-second workflow is read at different times. The single-source proposal tests 0 ≤ seconds ≤ 86400. Only the time of observation changes.",
        table(["Seconds after stop","Old","Fixed","Check old","Check fixed"],summarize()),
        "A different start and nine durations yielded 0/9 paired retrieval hits. Eight of the nine healthy completed controls alarmed. Seven text rotations and seven matched controls produced no primary model hits. These are dependent variations of two cases. See [transfer data](transfer.json) and [original test replay](history.json)."])
    return "\n\n".join(parts)


def cases():
    entries=["# Historical audit ledger", "D docstring, M manual, T historical test, C caller. Links point to exact base commits. PR numbers are derived from the archive instance identifiers. The pinned archive patch is authoritative for replay."]
    rows=[]
    for k,p in CASES.items():
        j=J[k]
        refs=" ".join(f"[{t}]({link(p,e)})" for t,e in p["evidence"].items())
        rows.append([f'[{k}]({j["upstream"]})',GROUP[k],p["target"],refs,j["kind"],j["reason"]])
    entries.extend([table(["Project / PR","Split","Unit","Spans","Status","Adjudication"],rows),"## Mappings to later tests"])
    for k,(w,) in W.items():
        a,b=OBS[k][0]["before"],OBS[k][0]["after"]
        old="ordinary return" if a["normal"] else a["error"]
        tag="archive fail-to-pass ID present" if w["archive_match"] else "ID absent in archive fail-to-pass list"
        entries.append(f'**{k}** · `{w["test"]}` · {tag} · {old}. {w["mapping"]}')
    entries.append("See [arguments and asserted values](witnesses.json), [observed results](observations.json) and [vote trace](results.json).")
    return "\n\n".join(entries)


def explorer():
    raw={m:{q["case"]:q["text"] for q in read("raw/"+m+".json")["rows"] if q["view"]=="full"} for m in MODELS}
    content={}
    for k,p in CASES.items():
        content[k]=dict(group=GROUP[k],unit=p["target"],links={t:link(p,e) for t,e in p["evidence"].items()},
            audit=J[k], history=W.get(k,[]), answers={m:raw[m][k] for m in MODELS},
            support=read("support.json")[k], obs=OBS[k], decisions=RESULTS["decisions"][k],probe=D["probe"]["details"][k])
    template=(ROOT/"viewer.html.in").read_text(encoding="utf-8")
    data=json.dumps(dict(cases=content,methods=NAMES,clock=summarize()),ensure_ascii=False,separators=(",",":"))
    return template.replace("/*DATA*/",data.replace("<","\\u003c").replace("&","\\u0026"))


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--check",action="store_true")
    a=p.parse_args()
    for filename, text in (("TABLES.md",tables()),("CASES.md",cases()),("explore.html",explorer())):
        data=(text.rstrip()+"\n").encode()
        path=ROOT/filename
        if a.check:
            require(data==path.read_bytes(),"report drift "+filename)
        else:
            path.write_bytes(data)
    print("Verified tables, project ledger and self-contained viewer" if a.check else "Wrote reports")
