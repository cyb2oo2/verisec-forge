"""Deterministic tables, per-call provenance, and offline question replay."""
from urllib.parse import quote
import sys
from utils import read,require,ROOT,encode
from family import PROJECTS,Panel,OLD,CLOSED
from score import records

A=read("results.json")
C=read("cases.json")
F=read("feedback.json")
X=read("stress.json")
J=read("review.json")
METHODS=("random","lex","shape","entropy","gain","plan","Q7","Q1","DS","text","bare")


def value(x):
    return encode(x).decode()


def table(head,rows):
    def line(items):
        return "| "+" | ".join(str(x).replace("|","\\|") for x in items)+" |"
    return "\n".join([line(head.split()),line(["---"]*len(head.split())),*map(line,rows)])


def den(x):
    x=round(x,3)
    return int(x) if x==int(x) else x


def report(d):
    n=d["n"]
    for name in METHODS:
        if name not in d["methods"]:continue
        path=d["methods"][name]["steps"]
        z=path[-1]
        yield [name,*[den(n*v["hit"]) for v in path],*[den(n*z[b]) for b in
               ("wrong","defer","refuted","false_pass","miss","false_alarm","witness")],
               round(z["eliminated"],2),round(z["entropy"],3)]


def tables():
    parts=["# Clarification results",
        "All counts are per project except exact random expectations and the final two columns. Hit requires a single correct normal prediction. At two questions, wrong means a unanimous wrong prediction, defer includes refuted sets, false-pass means explicitly accepting an incorrect old result, and miss includes deferral. Alarm on an unchanged target is a false alarm. Other-witness counts a different queried call with an observable ordinary mismatch. Last columns give mean number of distinct rows removed and mean remaining target entropy in bits. Empty sets have entropy zero and cannot authorize decisions.",
        "Rows use the same decoder. Lex measures argument overlap. Shape adds type and structural features. Entropy is reply uncertainty. Gain optimizes target information. Plan is a uniform two-step planner. Q7, Q1 and DS use calls and the table. Text is Q7 with calls and old code. Bare gives Q7 only a table. The same text path is decoded under both banks. See [methods](METHOD.md)."]
    for mode in (CLOSED,OLD):
        for group,t in (("all","1"),("main","1"),("confirmation","1"),("changed","1"),("repairs","1"),("all","2")):
            d=A["metrics"][group][mode][t]
            parts += [f"## {mode} · {group} · "+("new" if t=="1" else "stable control"),
                f"{d['n']} targets, {d['coverage']} with a correct forecast initially present, {d['possible']} with a sufficient subset within budget. Minimum costs `{value(d['minimum'])}`.",
                table("Route Hit@0 Hit@1 Hit@2 Wrong Defer Refuted False-pass Miss False-alarm Other-witness Rows-removed Bits",report(d))]
    parts += ["## Paired Q7 versus gain on new targets",
        "The primary comparison uses the closed family. Two-sided sign tests exclude ties. The owner test groups projects before comparing signs. These are descriptive checks on a convenience sample.",
        table("Family Split Wins Losses Ties Δ-project-pp Sign-p Owners Δ-owner-pp Owner-sign-p",
         [[m,g,len(x["wins"]),len(x["losses"]),x["ties"],round(100*x["diff"],2),x["sign_p"],x["owners"],
           round(100*x["owner_mean"],2),x["owner_sign_p"]] for m in (CLOSED,OLD) for g in ("all","main","confirmation")
           for x in [A["metrics"][g][m]["1"]["effects"]["gain"]]]),
        "## Two fixed choices versus reselecting the second",
        "Different compares unordered pairs. For plan the fixed pair optimizes both steps jointly without a reply. Other methods use the two highest first-round ranks.",
        table("Bank Route Different Fixed-hits Active-hits Gained Lost",[
            [m,a,*[r[k] for k in ("different","fixed_hit","active_hit","gain","loss")]]
            for m,d in F["summary"].items() for a,r in d["1"].items()]),
        "## Earlier program plus three alternative policies",
        "Means per eligible project. Uniform includes all 220 triples. The same deterministic gain rule makes both purchases. Corrections include features. A target hit does not establish generalization.",
        table("Selection Compatible Distinct Correction-available Hit Wrong Refuted",[
            [name,*[round(z[v],4) for v in ("compatible","distinct","offers_correction","hit","wrong","refuted")]]
            for name,z in A["proposals"]["all"].items()]),
        "## Measurements",
        table("Model Stage Placements Tokens Seconds",[
            [m,k,int(v["positions"]),int(v["tokens"]),round(v["seconds"],4)]
            for m,d in A["cost"].items() for k,v in d["breakdown"].items()]),
        table("Model Main-placements Main-tokens Batch-s Load-s Peak-GiB",[
            [m,int(v["total"]["positions"]),int(v["total"]["tokens"]),v["total"]["seconds"],round(v["load"],3),round(v["peak"]/2**30,3)]
            for m,v in A["cost"].items()]),
        "The supplemental switch run, aborted initial attempt and timing boundaries are described in [reproduction](REPRODUCE.md).",
        table("CPU-route Episodes Median-ms",[[k,d["episodes"],round(d["median_ms"],3)] for k,d in read("cpu.json")["policies"].items()]),
        "## Supplemental stress tests",
        table("Project Extra Verified Added Closed-before Closed-after Old-before Old-after",[
            [k,r["n"],r["verified"],r["added"],r[CLOSED]["before"],r[CLOSED]["after"],r[OLD]["before"],r[OLD]["after"]] for k,r in X.items()]),
        table("Project Set N Earlier-errors Later-errors Adapter-errors Broken-agreements",[
            [k,g,z["n"],z["old_errors"],z["later_errors"],z["policy_errors"],len(z["counterexamples"])]
            for k,r in X.items() if "proposal" in r for g,z in
            [("remaining",r["proposal"]["extra"]),("grid",r["proposal"]["grid"]),*r["proposal"]["groups"].items()]])]
    return "\n\n".join(parts)+"\n"


def ledger():
    data=records()
    parts=["# All selected historical calls",
        "Call 0 is the common starting point. 1 is the added target and 2 is the holdout control. Only calls 3 onward may be purchased. The old and later cells are observed results. A dash indicates an unavailable observation. Follow the source links to see exact checks, including the unsupported truthiness case. A flag alone does not qualify a repair."]
    public={}
    for k,p in PROJECTS.items():
        c=C[k]
        ref="https://github.com/"+p["repo"]
        def link(side,item):
            lines=item["old"] if side=="base" else item["lines"]
            if not lines:return None
            return f"{ref}/blob/{p[side]}/{quote(p['test'])}#L{lines[0]}-L{lines[1]}"
        def code(side):
            return f"{ref}/blob/{p[side]}/{quote(p['unit'][0])}"
        h=ref+"/commit/"+p["change"]
        parts += [f"## {k} · {p['split']} · {c['change_type']}",
            f"[Parent]({code('base')}) · [Later]({code('change')}) · [Commit]({h})"+
            (f" · [Related issue]({ref}/issues/{J[k]['issue']})" if "issue" in J[k] else ""),
            J[k]["note"]]
        ex=public[k]=dict(fn=p["fn"],split=p["split"],note=J[k]["note"],url=h,
            baseline=c["old"],changed=c["changed"],kind=c["change_type"],reasons=c["reasons"],
            calls=[dict(x=value(t["args"]),url=link("change",t),answer=value(y)) for t,y in zip(p["calls"],data["answers"][k])])
        def fmt(v):
            return "—" if v is None else "`"+v+"`"
        parts.append(table("ID Arguments Earlier Later Source",[
            [i,fmt(value(t["args"])),fmt(c["old"][i]),fmt(c["new"][i]),
             (f"[old]({link('base',t)}) / " if t["old"] else "")+f"[assertion]({link('change',t)})"]
             for i,t in enumerate(p["calls"])]))
        if not c["eligible"]:
            parts.append("Excluded · "+", ".join(c["reasons"]))
            continue
        parts.append("Restricted proposals · "+" / ".join(c["proposal"]["chosen"]))
        rows=[]
        for bank in (CLOSED,OLD):
            ex[bank]={}
            for tag,s in c["spaces"][bank].items():
                family=Panel(k,data).space(int(tag),bank)
                ex[bank][tag]=dict(rows=s["rows"],codes=s["columns"],na=s["unavailable"],
                   y=s["replies"],paths={a:v["asked"] for a,v in s["methods"].items() if a in ("Q7","gain","shape","text","Q1","DS")},
                   results=[family.values[int(tag)][r[0]] for r in s["rows"]],proof=s["certificate"])
                for name in ("gain","Q7","text","Q1","DS"):
                    r=s["methods"][name]
                    z=r["steps"][2]
                    state=next(a for a in ("hit","wrong","refuted","invalid","ambiguous") if z[a])
                    rows.append([bank,tag,len(s["rows"]),s["certificate"]["minimum"],name,*r["asked"],state])
        parts += [table("Bank Target Rows Minimum Selector First Second Result",rows)]
    return "\n\n".join(parts)+"\n",public


if __name__=="__main__":
    case,public=ledger()
    html=(ROOT/"template.html").read_text(encoding="utf8").replace("__PAYLOAD__",encode(public).decode().replace("<","\\u003c"))
    for f,b in (("CASES.md",case),("TABLES.md",tables()),("explore.html",html)):
        if "--check" in sys.argv:require((ROOT/f).read_bytes()==b.encode(),f)
        else:(ROOT/f).write_bytes(b.encode())
    print(len(public),"project pages and complete tables verified")
