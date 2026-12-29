"""Generate traceable tables and a self-contained comparison viewer from sealed data."""
import warnings
import sys
from report import *
from split import targets
from language import predict,plain
from check_rule import compare

def fmt_md(x):
    return "`"+fmt(x).replace("|","&#124;").replace("`","&#96;")+"`"

def put(path,text):
    content=(text.strip()+"\n").encode()
    if "--check" in sys.argv:require((ROOT/path).read_bytes()==content,"regenerate "+path)
    else:(ROOT/path).write_bytes(content)

def repo(p):return "https://github.com/"+p["repo"]
def permalink(p,s,n):return repo(p)+"/blob/"+p[s]+"/"+p["test"]+"#L"+str(n)

def cases(meta,answers,scores):
    lines=["# Evidence ledger","",
       "One entry per functional change, including both policy contrasts. The upstream project authors wrote the implementations, tests and changes. verisec curated, executed and evaluated them. Every extracted assertion and exact source line is in [answers.json](answers.json). Parent lines belong to the parent commit. Added lines belong to its child. The classification describes this developer change. It does not certify uniqueness of the inferred contract.",
       "","[Study](README.md) · [All model records](raw) · [Scoring rules](PROTOCOL.md)",""]
    for k,p in sorted(meta.items(),key=lambda e:(e[1]["group"],e[1]["fn"])):
        q=scores["Q7"]["judgments"][k]
        pos,neg=targets(answers[k])
        lines+=["## "+p["fn"]+" · "+p["group"],"",
        f'[{p["repo"]}]({repo(p)}) · [Parent source]({repo(p)}/blob/{p["b"]}/{p["entry"]}) · [Change {k}]({repo(p)}/commit/{p["c"]})',"",
        p["note"],"",
        f'{p["counts"][0]} stable parent tests, {p["counts"][1]} additions and {p["counts"][2]} ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.',"",
        "| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |",
        "|---|---|---|---|---|---|---|---|"]
        for s,t,tag in (("c",pos,"WRONG"),("b",neg,"OK")):
            r=q[tag]
            lines.append("| "+" | ".join([f'[{tag} L{t["line"]}]({permalink(p,s,t["line"])})',
                fmt_md(t["x"]),fmt_md(t["before"]),fmt_md(t["y"]),r["words"],r["reverse"],r["balanced"],fmt_md(r["value_prediction"])])+" |")
        lines+=["","7B initial parent-only expression","", "```text",
            plain(read("raw/blind/Q7.json")["records"]["seed"][p["blind"]]["text"]),"```",""]
    p=read("exception.json")
    lines+=["## Excluded before inference","",f'[{p["repo"]}]({repo(p)}/commit/{p["c"]}) raised a panic on the negative split regression. The ordinary return criterion excludes this change. No replacement.']
    put("CASES.md","\n".join(lines))

def tables(scores):
    lines=["# Scores, decisions and costs","","[Protocol](PROTOCOL.md) · [Per-project evidence](CASES.md) · [Raw summaries](results.json) · [Full Chinese report](README.md)","",
      "The same projects recur across arms. Do not add counts across conditions. Model IDs and pinned revisions are in [models.json](../models.json).",
      "","## Measurement controls","","Each cell has eight cases. A gate requires six or more correct in each category. Reversing order changes the final list of acceptable words. Balanced uses mean logits after inverse permutation.","",
      "| Model | Channel | Wrong | OK | Insufficient | Pass |","|---|---|---:|---:|---:|---|"]
    for m,s in scores.items():
        for a,v in s["calibration"]["arms"].items():
            lines.append(f'| {m} | {a} | '+" | ".join(map(str,v["recall_counts"].values()))+f' | {v["gate"]} |')
    for label in ("repairs","main","confirm","contrast"):
        lines+=["","## "+label,"","Each project supplies one disagreement and one stable check. The contrast label uses later behavior as reference only. TP and FP are alarms. Misses include withheld and malformed answers. TN requires explicit acceptance. Pair requires both classifications right. Value and nocode use an external comparison. Exact means the actual corrected value, not just disagreement. A dash denotes a different task.","",
        "| Model | Arm | Projects | TP | Miss | FP | TN | Withheld or invalid | Pair | Exact |","|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for m,s in scores.items():
            j=s["groups"][label]["judge"]
            for a,v in j["arms"].items():
                lines.append(f'| {m} | {a} | {j["n"]} | {v["tp"]} | {j["n"]-v["tp"]} | {v["fp"]} | {v["tn"]} | {v["withheld"]} | {v["paired"]} | {v.get("corrected","–")} |')
        lines+=["","Parent-only synthesis. Program is syntactic acceptance. Distinct requires a total observed mapping outside the typed old edits. Strict requires all changed and stable calls. Preserved includes the visible calls. Unseen false alarms exclude seed and query pool, even for strategies that did not read them. Raw test totals overrepresent larger projects.","",
        "| Model | Arm | Program | Distinct | Corrected calls | Preserved stable | False alarms on unseen stable | Correct paired values | Strict projects |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
        for m,s in scores.items():
            b=s["groups"][label]["programs"]
            for a,v in b["arms"].items():
                if a in ("nearest","identity","parent") and m!="Q7":continue
                model="static" if a in ("nearest","identity","parent") else m
                lines.append(f'| {model} | {a} | {v["parse"].get("program","–" if model=="static" else 0)} | {v.get("outside","–")} | {v["recovered"]}/{v["wrong"]} | {v["retained"]}/{v["stable"]} | {v["fa"]}/{v["unseen"]} | {v["paired"]} | {v["complete"]}/{b["n"]} |')
    lines+=["","## Same-trigger diagnostic","","Each count requires the correct verdict on both possible observed returns at the very same regression input. Joint requires passing both explicit, incompatible requirements. These are retrospective interventions, never autonomous detections.","",
        "| Model | Channel | Full | Hidden body | Explicit | Reversed requirement | Joint | Rebatch changes |","|---|---|---:|---:|---:|---:|---:|---:|"]
    for m,s in scores.items():
        j=s["stress"]["groups"]["repairs"]
        for a in ("words","reverse","balanced"):
            lines.append("| "+m+" | "+a+" | "+" | ".join(str(z) for z in j[a].values())+" |")
    lines+=["","## Cost","","One record is one prompt. Each letter permutation counts. Generated tokens include termination if emitted. Logit-only records have zero decoded tokens. Inference seconds are sums of timed batches including transfers. Session wall seconds include imports and checkpoint loading. Measurements cover nine projects, calibration and separate interventions. No claim of equal FLOPs or cost across models.","",
            "| Model | Job | Prompts | Input tokens | Generated tokens | Inference s | Wall s | Peak allocated GiB |",
            "|---|---|---:|---:|---:|---:|---:|---:|"]
    for m,s in scores.items():
        for a,v in s["cost"].items():
            lines.append(f'| {m} | {a} | {v["calls"]} | {v["input"]} | {v["output"]} | {v["seconds"]:.2f} | {v["wall"]:.2f} | {v["peak"]/2**30:.2f} |')
    lines+=["","## Individual inference budgets","","All raw phases are included. The selector can abstain. Adaptive calls only run if it chose a valid input. The static selector bypasses that prompt. The refutation arm inspects all pool results. Parent-only forecasting and supplied-call diagnostics are distinct costs.","",
      "| Model | Phase | Arm | Calls | Input | Generated | Batch s |","|---|---|---|---:|---:|---:|---:|"]
    for m,s in scores.items():
        for phase,c in s["cost"].items():
            for a,v in c["arms"].items():
                lines.append(f'| {m} | {phase} | {a} | {v["calls"]} | {v["input"]} | {v["output"]} | {v["seconds"]:.3f} |')
    put("TABLES.md","\n".join(lines))

def interactive(meta,views,answers,logs,scores):
    payload=[]
    for k,p in meta.items():
        i=p["blind"]
        pos,neg=targets(answers[k])
        parent=[r for r in answers[k] if r["origin"]=="parent"]
        bad=[r for r in answers[k] if r["y"]!=r["before"]]
        card=dict(fn=p["fn"],repo=p["repo"],group=p["group"],url=permalink(p,"c",pos["line"]),
           pos=pos,neg=neg,seed=views[i]["seed"],models={})
        for m,z in scores.items():
            log=logs[m]["blind"]["records"]
            pred={}
            for a in ("seed","adaptive","fixed","refute","masked"):
                raw=log[a].get(i,log["seed"][i])["text"]
                pred[a]=dict(text=plain(raw),old=compare(raw,parent),new=compare(raw,bad),
                    example=predict(raw,pos["x"]),summary=z["contracts"][k]["arms"][a])
            card["models"][m]=dict(pred=pred,judge=z["judgments"][k],
                stress=z["stress"]["cases"][k],challenge=log["challenge"][i]["text"])
        payload.append(card)
    template=(ROOT/"template.html").read_text(encoding="utf8")
    put("explore.html",template.replace("__PAYLOAD__",encode(payload).decode().replace("<","\\u003c")))

if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    meta,views,answers,logs=load()
    z=read("results.json")
    cases(meta,answers,z)
    tables(z)
    interactive(meta,views,answers,logs,z)
