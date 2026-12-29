"""Generate a self-contained bilingual data appendix and Chinese decision replay."""
from urllib.parse import quote
from score import *

FRAME = read("frame.json")
RETURNS = read("returns.json")
QUESTIONS, GOLD = questions()
RESULTS = read("results.json")


def write(file, contents):
    b = (contents.strip()+"\n").encode()
    if "--check" in sys.argv:
        require((ROOT/file).read_bytes()==b, file+" drift")
    else:
        (ROOT/file).write_bytes(b)


def source(key):
    p = FRAME["candidates"][key]
    return "https://github.com/"+p["repo"]+"/blob/"+p["rev"]+"/"+quote(p["file"])+"#L"+str(p["line"])


def link(k):
    p = FRAME["candidates"][k]
    return "["+p["repo"]+" · "+p["fn"]+"]("+source(k)+")"


def search_cases():
    lines = ["# Search cases and source attribution","",
        "Each link points to the original author's declaration at the sampled revision. All credit for the original implementations belongs to the respective maintainers. Each line uses the same list and target for both functions. The study supplied the duplicate-key calls and normalized the interfaces. Different matching indices need not indicate any error. The disagreement column is computed over all 252 calls. A pair gets two diagnostic calls selected before inference.","",
        "| Pair | Body A | Body B | Different / 252 | List | Key | A | B |","|---|---|---|---:|---|---:|---:|---:|"]
    for p in FRAME["pairs"]:
        a,b = p["units"]
        for j in p["queries"]:
            x,t = PANEL[j]
            lines.append(f'| {p["id"]} | {link(a)} | {link(b)} | {p["disagreements"]} | `{x}` | {t} | {RETURNS[a][j]} | {RETURNS[b][j]} |')
    lines+=["","## Same behavior under different source code","",
        "The full response vector is a behavioral fingerprint on this particular finite domain. Owner-level separation does not guarantee independent algorithms.",
        "","| Vector digest prefix | Implementations |","|---|---|"]
    groups = defaultdict(list)
    for p in FRAME["pairs"]:
        for k in p["units"]:
            groups[sha(RETURNS[k])[:12]].append(link(k))
    for digest,members in sorted(groups.items()):
        lines.append("| "+digest+" | "+", ".join(members)+" |")
    write("CASES.md","\n".join(lines))


def line(*values):
    return "| "+" | ".join(map(str,values))+" |"


def tables():
    rows = ["# Counts and readout audit","",
        "Y, N, ? mean yes, no and insufficient evidence. Each triple has one of each. A tie is an equal highest score on at least one path. Gain and loss compare correct native vs correct split judgments. Other flips are changes between two mistakes. ABC pools single judgments over all six reassignments. These are paired readings of the same item.",
        "","## Segmentation on identical visible candidates","",
        line("Model","Task","Separator","N","Flips","Gain","Loss","Other flips","Stable wrong","Tie-free flips / eligible","ABC flips / total"),
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for m,r in RESULTS["models"].items():
        for t,d in r["panels"].items():
            for s,v in d["segmentation"].items():
                rows.append(line(m,t,s,v["n"],v["flip"],v["gained"],v["lost"],v["wrong_both_different"],v["stable_wrong"],
                             f'{v["flip_without_tie"]}/{v["without_tie"]}',f'{v["abc_flip"]}/{6*v["n"]}'))
    rows+=["","## Changing the displayed interface","",
        "Separator variation compares the three native mnemonic choices. Label variation compares the six semantic decisions on hash after undoing each A/B/C mapping.",
        "",line("Model","Task","N","Separator variation","Separator stable wrong","Label variation","Label stable wrong"),
        "|---|---|---:|---:|---:|---:|---:|"]
    for m,r in RESULTS["models"].items():
        for t,d in r["panels"].items():
            v=d["segmentation"]["hash"]
            rows.append(line(m,t,v["n"],d["separator_changed"],d["separator_stable_wrong"],v["permutation_unstable"],v["permutation_stable_wrong"]))
    rows+=["","## Answers by reader","",
        "Correct Y, N and ? have one eligible case per triple each. False Y counts YES on a NO. Miss Y counts any failure to produce YES on a YES. Refusal counts ? on Y or N. False commitment counts Y or N on ?. Invalid free text counts as a miss. The last column is correct among Y or N decisions. Stable wrong and loss numbers are intentionally retained.",""]
    for m,r in RESULTS["models"].items():
        rows+=["### "+m,"",line("Task","Reader","Correct","Triples","Y","N","?","False Y","Miss Y","Refusal","False commitment","Invalid","Decided correct"),
               "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for t,d in r["panels"].items():
            for a,v in d["outcomes"].items():
                rows.append(line(t,a,f'{v["correct"]}/{v["n"]}',f'{v["complete"]}/{v["blocks"]}',
                     *[v[c] for c in ("yes","no","unknown","false_yes","missed_yes","refusal","false_commit","invalid")],
                     f'{v["decided_correct"]}/{v["decided"]}'))
        rows+=[""]
    rows+=["## Body exchange, visible implementations only","",
           "Two judgments per contrast. A change involving an invalid response or abstention can count as changed but cannot count as a correct reversal. Exact tails are two-sided sign flips across whole owner pairs. They are descriptive. The baseline named constant always chooses YES on visible bodies. Static uses the midpoint heuristic. Bounds also checks inequality signs and updates on equality.",
           "",line("Model","Reader","Matched","Exchanged","Changed pairs","Both right","Both reversed","Difference","Sign tail"),
           "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for m,modes in [("rules",RESULTS["baselines"])]+[(m,r["panels"]["go"]["paired"]) for m,r in RESULTS["models"].items()]:
        for a,v in modes.items():
            rows.append(line(m,a,f'{v["matched"]}/{v["n"]}',f'{v["swapped"]}/{v["n"]}',v["changed"],
                             v["correct_pairs"],v["reversed_pairs"],v["delta"],f'{v["tail"]:.5f}'))
    rows+=["","## Resources","",
          "Scoring multiple paths reuses model states. Per model, one pass per prompt and separator contributes to both token paths. A six-map mean requires six renderings and the agreement policy uses nine. The natural reader uses the original instruction without forced answer tokens. Wall time includes loading and input preparation.",
          "",line("Model","Teacher-forced rows","Padded tokens","Scoring s","Free rows","Free tokens","Free s","Setup s","Wall s","Peak GiB"),
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for m,r in RESULTS["models"].items():
        c=r["cost"]
        rows.append(line(m,c["forced"]["passes"],c["forced"]["padded"],round(c["forced"]["seconds"],2),c["free"]["passes"],
                         c["generated"],round(c["free"]["seconds"],2),round(c["load"],2),round(c["wall"],2),round(c["peak"]/2**30,2)))
    write("TABLES.md","\n".join(rows))


def explorer():
    data=dict(items={},models={},groups={},mappings=MAPS)
    for q in QUESTIONS:
        k=q["id"]
        data["items"][k]=s=dict(q,truth=GOLD[k])
        data["groups"].setdefault(q["group"],{})[GOLD[k]]=k
        if q["task"]=="go" and q["unit"]!="hidden":
            u=q["unit"]
            s.update(repo=FRAME["candidates"][u]["repo"],url=source(u),actual=RETURNS[u][q["panel"]])
    for m in MODELS:
        log=read("raw/"+m+".json")
        data["models"][m]=dict(alphabet=log["alphabet"],rows=log["rows"],free=log["free"],
                              summary=RESULTS["models"][m]["panels"])
    html=(ROOT/"template.html").read_text(encoding="utf8")
    write("explore.html",html.replace("__DATA__",encode(data).decode().replace("<","\\u003c")))


if __name__=="__main__":
    search_cases()
    tables()
    explorer()
    print("Verified source links, tables and offline replay." if "--check" in sys.argv else "Report assets generated.")
