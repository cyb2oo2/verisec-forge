"""Build the auditable numerical appendix and the offline teaching interface."""
import sys
from collections import Counter
from common import ROOT, read, require, encode, sha
from game import split, WORLDS, truth, certificate, consistent, histories
from tasks import PROJECTS, OBS, selected, titles
from score import MODELS, decode, runs

NAMES = {"Q7": "Qwen Coder 7B", "Q1": "Qwen Coder 1.5B", "DS": "DeepSeek Coder 1.3B"}
LABEL = {"main": "Model", "masked": "No trace", "alias": "Renamed", "static": "Static",
         "greedy": "Greedy", "dp": "Optimal", "fixed": "Fixed", "random": "Random"}


def pct(x):
    return f"{100 * x:.1f}%"


def frac(r, x, d="n"):
    return pct(r[x] / r[d]) if r[d] else "—"


def build_viewer(data):
    db = {"models": {}, "projects": {}, "states": {}}
    for h in sum(histories(), []):
        db["states"][h] = [certificate(h), len(consistent(h)),
                           dict(Counter(truth(w) for w in consistent(h)))]
    for k, project in PROJECTS.items():
        case, alt = selected(k)
        db["projects"][k] = dict(names=titles(k, "main"), call=case["call"], actual=repr(case["actual"]),
                                 other=repr(alt), group="确认组" if k in split()["confirmation"] else "主组",
                                 version=project["release"], source=project["witness"]["member"],
                                 line=project["lines"][OBS[k]["cases"].index(case)])
    for m in MODELS:
        pred, _ = decode(read(f"raw/{m}.json"))
        table = data["models"][m]["all"]["metrics"]
        db["models"][m] = {
            "score": {key: [table[key + "/model"][x] / table[key + "/model"]["n"]
                            for x in ("certified", "justified")] for key in ("main", "static", "fixed", "random")},
            "choices": {k: v for k, v in pred.items() if k.split("/")[1] in ("main", "judge")}}
    template = (ROOT / "viewer.html.in").read_text(encoding="utf8")
    payload = encode(db).decode().replace("<", "\\u003c").replace("&", "\\u0026")
    return template.replace("@@DATA@@", payload)


def appendix(data, extra):
    out = ["# Active evidence acquisition | Numerical appendix", "",
           "[Study](README.md) · [Evidence checker](CHECKER.md) · [Machine-readable counts](results.json) · [Sensitivity](supplement.json)", "",
           "Each deployment has the same weight. The uncertainty unit is the project. Positive gains are over the best fixed pair. "
           "The interval is a paired project bootstrap. The sign test drops ties. Q7 is primary.", "",
           "|Model|Split|Projects|Certified at 2|Gain in pp|95% interval in pp|Wins / ties / losses|Sign p|",
           "|---|---|---:|---:|---:|---:|---:|---:|"]
    for m, model in data["models"].items():
        for group in ("main", "confirmation", "all"):
            v = model[group]
            p = v["primary"]
            lo, hi = p["ci"]
            out.append(f"|{m}|{group}|{v['n']}|{frac(v['metrics']['main/model'], 'certified')}|"
                       f"{100*p['delta']:+.2f}|[{100*lo:+.2f}, {100*hi:+.2f}]|"
                       f"{p['wins']} / {p['ties']} / {p['losses']}|{p['p']:.6g}|")
    out += ["", "## What a purchase can establish", "",
            "The registry plus one named profile each covers 25% if fixed before seeing any records. "
            "The other four fixed pairs yield zero. Uniform sampling averages all ordered pairs. "
            "The optimal adaptive ceiling is 50% at two purchases and 62.5% at three. "
            "No initial or single purchase can prove a decisive verdict.", ""]
    for m, model in data["models"].items():
        v = model["all"]
        d = v["diagnostic"]
        x = extra["models"][m]
        out += [f"## {NAMES[m]}", "",
                "Each row averages 384 deployments, with the 12 random paths per deployment exactly integrated. "
                "Certified measures acquisition with a perfect reader. Justified counts only supported correct commitments by this model. "
                "Read errors among certified cases include deferrals. Miss and false alert use the hidden truth. "
                "Unsupported includes guesses that happen to agree with the hidden truth. Risk charges 1 per wrong or unsupported commitment "
                "and 0.25 per deferred determinate world.", "",
                "|Selector / reader / budget|Queries|Certified|Justified|Read errors given certificate|Raw miss|False alert|Unsafe given ambiguous|Unsupported given unresolved|Bad given committed|Risk|",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        keys = (["main/defer/0", "main/model/0", "main/model/1", "static/model/1"] +
                [s + "/model" for s in LABEL] + ["optional/model/2", "main/early/2", "full/model/3"] +
                [s + "/ideal" for s in ("main", "random", "fixed", "static", "dp")] + ["full/ideal/3"])
        for key in keys:
            r = v["metrics"][key]
            out.append(f"|{key}|{r['queries']/r['n']:.2f}|{frac(r,'certified')}|{frac(r,'justified')}|"
                       f"{frac(r,'failed_read','certified')}|{frac(r,'misses','violations')}|"
                       f"{frac(r,'false_alerts','conform')}|{frac(r,'unsafe','ambiguous')}|"
                       f"{frac(r,'unsupported','unresolved')}|{frac(r,'bad','committed')}|{r['risk']/r['n']:.4f}|")
        out += ["", "The default budget is two. Optional starts with a charged register. Early stops when the current reader reports any label except insufficient evidence. "
                "Full purchases all three informative records. Defer always abstains. A dash means zero denominator.", "",
                "|View|Register first /24|Repeat first /24|Correct next given one active /48|Switch both /24|Register and switch /24|Coverage range over exact ties|",
                "|---|---:|---:|---:|---:|---:|---:|"]
        for view in ("main", "alias", "masked"):
            lo, hi = x["coverage_bounds"][view]
            a, b, c, e, f = [d.get(view + "_" + key, 0) for key in ("first_r", "first_t", "matched", "switch", "first_and_switch")]
            out.append(f"|{view}|{a}|{b}|{c}|{e}|{f}|{pct(lo)} to {pct(hi)}|")
        out += ["", f"Optional stop when impossible {d['stop_when_impossible']}/48. Unnecessary stops {d['stop_when_possible']}/48. "
                f"All four optional decisions correct {d['optional_all']}/24. Topic navigation {d['topics_correct']}/48 and {d['topics_both']}/24 pairs. "
                f"Lexical matches {d['lexical_correct']}/48 and {d['lexical_both']}/24 pairs.", "",
                "|Policy|Reference|Label|Complies|Violates|Insufficient|Conflict|",
                "|---|---|---|---:|---:|---:|---:|"]
        for key in ("main/model", "static/model", "full/model/3"):
            r = v["metrics"][key]
            labels = ["pass", "fail", "missing", "conflict"]
            for ref in ("visible", "hidden"):
                for y in labels:
                    cells = "|".join(str(r.get(f"{ref}_{y}_{z}", 0)) for z in labels)
                    out.append(f"|{key}|{ref}|{y}|{cells}|")
        out += ["", f"Load time {model['load_s']:.2f} s. Exact ties {model['ties']}/2160. "
                "Timings are synchronized batch measurements. Token counts below include every rotation.", "",
                "|Batch family|Positions|Tokens|Padded|Seconds|", "|---|---:|---:|---:|---:|"]
        for tag, r in model["costs"].items():
            out.append(f"|{tag}|{r['positions']}|{r['tokens']}|{r['padded']}|{r['seconds']:.3f}|")
        out += ["", "Mean uncached non-padding input tokens for one realized path.", "",
                "|Route|Selector|Reader|", "|---|---:|---:|"]
        for tag, r in x["path_tokens"].items():
            out.append(f"|{tag}|{r['selector']:.1f}|{r['reader']:.1f}|")
        out += [""]
    out += ["## Evidence index", "", "The project link points to the pinned release. Member paths and exact archive hashes are in [the manifest](projects.json). "
            "The line numbers refer to the two original assertion or example starts, not to the generated scenarios.", "",
            "|Project|Release|Split|Function|Witness|Lines|Q7 certified /16|Q7 justified /16|",
            "|---|---|---|---|---|---|---:|---:|"]
    for group, keys in split().items():
        for k in keys:
            p = PROJECTS[k]
            v = data["models"]["Q7"][group]["projects"][k]["main"]
            link = f"https://pypi.org/project/{p['distribution']}/{p['release']}/"
            out.append(f"|[{k}]({link})|{p['release']}|{group}|`{p['target']}`|`{p['witness']['member']}`|"
                       f"{p['lines'][0]}, {p['lines'][1]}|{v['coverage']*16:.0f}|{v['justified']*16:.0f}|")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    results = read("results.json")
    for file, expected in [("explore.html", build_viewer(results)),
                           ("TABLES.md", appendix(results, read("supplement.json")))]:
        path = ROOT / file
        if "--check" in sys.argv:
            require(path.read_bytes() == expected.encode(), file)
        else:
            path.write_bytes(expected.encode())
        print(file, sha(expected))
