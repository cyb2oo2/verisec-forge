"""No GPU, network or source checkout required. Audit evidence and raw letter scores."""
from collections import Counter
from itertools import combinations
from pathlib import Path
import ast
import re
from common import check, sha, read, require, ROOT
from game import (WORLDS, ACTIONS, START, truth, outcomes, certificate, consistent, split,
                  histories, optimal, minimal, pair_stats, observe)
from tasks import corpus, titles, selected, OBS, PROJECTS
from score import MODELS, menus, decode, evaluate


def design():
    def norm(x):
        return re.sub("[^a-z0-9]", "", x.lower())
    prior = set(read("../excluded.json")) | set(read("screen.json")["previous_candidates"])
    prior |= {sha(x["normalized"]) for x in read("../origins.json")["projects"].values()}
    for k, p in read("../contracts/projects.json").items():
        prior |= {sha(norm(x)) for x in (k, p["distribution"], (p["project"] or k).split("/")[-1])}
    seen = set()
    require(set(PROJECTS) == set(OBS) == set(split()["main"] + split()["confirmation"]), "coverage")
    require(len(split()["main"]) == 16 and len(split()["confirmation"]) == 8, "group sizes")
    for k, p in PROJECTS.items():
        aliases = {sha(norm(x)) for x in (k, p["distribution"], p["project"].split("/")[-1])}
        require(not aliases.intersection(prior | seen), "alias: " + k)
        seen |= aliases
        require(read("screen.json")["considered"][k] == "in sample", k)
        c, d = OBS[k]["cases"]
        require(c["call"] != d["call"] and c["actual"] != d["actual"], "unpaired")
        for row in (c, d):
            require(sha(row["actual"]) == sha(row["expected"]) and row["ns"] >= 0, k)
            require(ast.parse(row["call"], mode="eval").body.func.id == p["target"], k)
    require(len(set(WORLDS)) == 16, "worlds")
    require(Counter(map(truth, WORLDS)) == {"pass": 5, "fail": 5, "missing": 4, "conflict": 2}, "labels")
    require(Counter(map(minimal, WORLDS)) == {"r": 4, "ra": 4, "rb": 4, "rab": 4}, "minimal purchases")
    require([optimal(START, n)[0] for n in range(4)] == [0, 0, .5, .625], "values")
    require(sorted(pair_stats().values()) == [0, 0, 0, 0, .25, .25], "fixed")
    levels = histories()
    require([len(x) for x in levels] == [1, 9, 28, 16], "history count")
    for h in sum(levels, []):
        # Recompute possibilities by projecting all full deployments onto these records.
        ws = [w for w in WORLDS if all(w[j] == h[j] for j, v in enumerate(h) if v != "-")]
        require(len(ws) > 0 and tuple(ws) == consistent(h), "belief")
        for w in ws:
            for j, a in enumerate(ACTIONS):
                if h[j] == "-":
                    after = observe(h, a, w)
                    require(outcomes(after).issubset(outcomes(h)), "information monotonicity")
                    if a == "t":
                        require(consistent(after) == consistent(h), "repeat changed belief")
    return levels


def parse(question, names):
    # A direct readable rule, implemented without consistency enumeration.
    r = re.search(r"^Register \| active profiles = (.+)$", question, re.M)
    if not r or r[1] == "NONE":
        return "missing"
    active = r[1].split()
    require(set(active).issubset(names.values()), "unknown source")
    need = {k: ast.literal_eval(v) for k, v in re.findall(r"^(\w+) \| required return = (.+)$", question, re.M)}
    if not set(active).issubset(need):
        return "missing"
    values = {sha(need[s]) for s in active}
    if len(values) > 1:
        return "conflict"
    result = ast.literal_eval(re.search(r"^Recorded return: (.+)$", question, re.M)[1])
    return "pass" if sha(result) in values else "fail"


def audit_prompts(levels):
    tasks = corpus()
    require(len(tasks) == 2160 and sum(len(x[1]) for x in tasks.values()) == 7896, "tasks")
    require(sha(menus()) == read("render.json")["menus"], "option drift")
    for k in PROJECTS:
        fixed = set()
        for h in sum(levels, []):
            q, opts = tasks[k + "/judge/" + h]
            require(parse(q, titles(k, "main")) == certificate(h), (k, h, "visible certificate"))
            fixed.add((q.split("Opened records:")[0], tuple(opts)))
        require(len(fixed) == 1, k)
        for view in ("main", "masked", "alias"):
            q, menu = tasks[f"{k}/{view}/{START}"]
            require("Nothing opened" in q and len(menu) == 4, k)
            pairs = []
            for h in levels[1]:
                q, opts = tasks[f"{k}/{view}/{h}"]
                require({a for a, _ in opts} == {a for a, v in zip(ACTIONS, h) if v == "-"}, h)
                require(("Recorded call:" not in q) == (view == "masked"), "trace control")
                if h[0] in "12":
                    source = titles(k, view)["a" if h[0] == "1" else "b"]
                    require("= " + source + "\n" in q, "switch")
                    pairs.append((q.replace("= " + source + "\n", "= ?\n"), opts))
            require(len(pairs) == 2 and pairs[0] == pairs[1], "changed menu")
        require(tasks[k + "/topics/0"][1] == tasks[k + "/topics/1"][1], "topic order")


def audit_logs():
    lock = check("protocol.lock.json")
    check("runs.lock.json")
    for model in MODELS:
        log = read(f"raw/{model}.json")
        require(log["protocol"] == lock and log["model"] == model, model)
        pred, ties = decode(log)
        counts = Counter()
        for key, r in log["records"].items():
            opts = menus()[key]
            n = len(opts)
            b = r["batch"]
            require(log["batches"][b]["view"] == key.split("/")[1] + "-" + str(n), "misgrouped")
            counts[b] += n
            require(re.fullmatch("[0-9a-f]{64}", r["ids"]), "id digest")
            # Invert the cyclic permutation analytically instead of using placements().
            z = [sum(row[(i-j) % n] for j, row in enumerate(r["scores"])) for i in range(n)]
            winners = [opts[i][0] for i in range(n) if z[i] == max(z)]
            require(winners == ties.get(key, [pred[key]]) and pred[key] == winners[0], key)
        for i, b in enumerate(log["batches"]):
            require(0 < counts[i] == b["positions"] and 0 < b["tokens"] <= b["padded"]
                    and b["seconds"] > 0, "batch")


def main():
    levels = design()
    audit_prompts(levels)
    audit_logs()
    actual = evaluate()
    require(sha(actual) == sha(read("results.json")), "score drift")
    for name, data in actual["models"].items():
        table = data["all"]["metrics"]
        for view, correct in (("fixed", 96), ("greedy", 192), ("static", 192), ("dp", 192)):
            require(table[view + "/ideal"]["certified"] == correct, view)
        require(table["random/ideal"]["certified"] == 384, "12 ordered random pairs per world")
        for r in table.values():
            require(r["n"] == r["decidable"] + r["ambiguous"], "totals")
            require(r["decidable"] == r["not_found"] + r["failed_read"] + r["justified"], "decomposition")
            require(r["committed"] == r["bad"] + r["justified"], "commitments")
            require(r["violations"] == r["raw_hits"] + r["misses"], "misses")
            require(r["risk"] == r["bad"] + .25 * r["denied"], "loss")
    check("release.lock.json")
    from diagnostics import supplementary
    require(sha(supplementary()) == sha(read("supplement.json")), "sensitivity drift")
    from budget import compute
    require(sha(compute()) == sha(read("budget.json")), "budget drift")
    from probe import inspect
    require(sha(inspect()) == sha(read("interface.json")), "interface drift")
    from gated import calculate
    require(sha(calculate()) == sha(read("gated.json")), "gated readout drift")
    print("OK | 24 projects | 384 deployments | 6480 prompts | 23688 placements | all scores reproduced")


if __name__ == "__main__":
    main()
