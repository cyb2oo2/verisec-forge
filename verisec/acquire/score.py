"""Locked decision metrics over exact, equally weighted worlds and visible histories."""
from collections import Counter
from functools import lru_cache
from itertools import permutations
import math
import re
from common import read, save, require
from game import (ACTIONS, LABELS, DEFINITE, WORLDS, START, split, rng, available, truth,
                  observe, certificate, loss, consistent, optimal, pair_stats, text_route)
from tasks import corpus, placements, registry, titles, OBS, PROJECTS

MODELS = ("Q7", "Q1", "DS")
ROUTES = ("main", "alias", "masked", "static", "fixed", "greedy", "dp", "random")


@lru_cache(None)
def menus():
    return {k: v[1] for k, v in corpus().items()}


def decode(log):
    require(set(log["records"]) == set(menus()), "keys")
    result = {}
    ties = {}
    for key, opts in menus().items():
        scores = log["records"][key]["scores"]
        require(len(scores) == len(opts), key)
        values = {k: 0.0 for k, _ in opts}
        for row, placement in zip(scores, placements(opts)):
            require(len(row) == len(opts) and all(map(math.isfinite, row)), key)
            for (k, _), val in zip(placement, row):
                values[k] += val
        winners = [k for k, z in values.items() if z == max(values.values())]
        if len(winners) > 1:
            ties[key] = winners
        result[key] = winners[0]  # seeded order independent of the evidence values
    return result, ties


def entropy(ws):
    counts = Counter(map(truth, ws))
    return -sum((n / len(ws)) * math.log2(n / len(ws)) for n in counts.values())


@lru_cache(None)
def greedy(h):
    ws = consistent(h)
    def cost(a):
        return round(math.fsum(entropy(consistent(observe(h, a, w))) for w in ws) / len(ws), 10)
    return min(available(h), key=cost)


def action(pred, k, h, route):
    if route == "static":
        names = titles(k, "main")
        return text_route(h, registry(h, names), names)
    if route == "fixed":
        return "ra"[4 - h.count("-")]
    if route == "greedy":
        return greedy(h)
    if route == "dp":
        return optimal(h, h.count("-") - 2)[1]
    return pred[f"{k}/{route}/{h}"]


def traverse(pred, k, route, w, reader, depth=2, pair=None):
    h = START
    queries = ""
    for j in range(depth):
        if reader == "early" and pred[f"{k}/judge/{h}"] != "missing":
            break
        if route == "optional" and j == 1:
            a = pred[f"{k}/optional/{h}"]
            if a == "stop":
                break
        elif pair:
            a = pair[j]
        elif route == "optional":
            a = "r"
        else:
            a = action(pred, k, h, route)
        h = observe(h, a, w)
        queries += a
    y = certificate(h) if reader == "ideal" else pred[f"{k}/judge/{h}"]
    if reader == "defer":
        y = "missing"
    return h, queries, y


def runs(pred, k, route, reader, depth=2):
    pairs = list(permutations(ACTIONS, 2)) if route == "random" else ["rab" if depth == 3 else None]
    for w in WORLDS:
        for pair in pairs:
            h, path, y = traverse(pred, k, route, w, reader, depth, pair)
            yield w, h, path, y


def summarize(rows):
    c = Counter()
    for w, h, path, y in rows:
        t, z = truth(w), certificate(h)
        yes, commit, cert = t in DEFINITE, y in DEFINITE, z in DEFINITE
        c.update({"n": 1, "queries": len(path), "risk": loss(w, h, y),
                  "decidable": yes, "certified": cert, "committed": commit,
                  "right": y == z, "justified": commit and y == z,
                  "unsupported": commit and not cert, "bad": commit and y != z,
                  "unresolved": not cert, "ambiguous": not yes, "unsafe": commit and not yes,
                  "hidden_right": y == t, "denied": yes and not commit,
                  "violations": t == "fail", "hits": y == z == "fail",
                  "misses": t == "fail" and y != "fail",
                  "false_alerts": t == "pass" and y == "fail", "conform": t == "pass",
                  "raw_hits": y == t == "fail",
                  "failed_read": cert and y != z, "not_found": yes and not cert,
                  "repeat": "t" in path, "missing": z == "missing", "missing_right": z == y == "missing",
                  "conflict": z == "conflict", "conflict_right": z == y == "conflict",
                  "visible_" + z + "_" + y: 1, "hidden_" + t + "_" + y: 1})
    return dict(c)


def stats(pred, keys, route, reader, depth=2):
    return summarize(row for k in keys for row in runs(pred, k, route, reader, depth))


def per_project(pred, k):
    out = {}
    for view in ("main", "masked", "alias"):
        a0 = action(pred, k, START, view)
        a1 = action(pred, k, "1---", view)
        a2 = action(pred, k, "2---", view)
        r = stats(pred, [k], view, "model")
        out[view] = dict(first=a0, switch=[a1, a2], both=a1 == "a" and a2 == "b",
                         coverage=r["certified"] / r["n"], justified=r["justified"] / r["n"],
                         risk=r["risk"] / r["n"])
    out["optional"] = [pred[f"{k}/optional/{i}---"] for i in range(4)]
    out["topics"] = [pred[f"{k}/topics/{i}"] for i in range(2)]
    out["lexical"] = []
    def words(s):
        return set(re.findall("[a-z0-9]+", s.lower()))
    for case in OBS[k]["cases"]:
        overlaps = [len(words(case["call"]) & words(t)) for t in PROJECTS[k]["titles"]]
        out["lexical"].append(str(overlaps.index(max(overlaps))))
    return out


def bootstrap(values, group):
    rand = rng(group, "paired")
    n = len(values)
    samples = sorted(sum(rand.choices(values, k=n)) / n for _ in range(10000))
    return [round(samples[i], 6) for i in (249, 9749)]


def paired(values, group):
    plus, minus = sum(x > 0 for x in values), sum(x < 0 for x in values)
    m = plus + minus
    p = min(1, 2 * sum(math.comb(m, k) for k in range(min(plus, minus) + 1)) / 2**m)
    return dict(delta=sum(values) / len(values), ci=bootstrap(values, group), wins=plus, losses=minus,
                ties=len(values) - m, p=p)


def analyze(pred, keys, group):
    table = {}
    for route in ROUTES:
        for reader in ("ideal", "model"):
            table[route + "/" + reader] = stats(pred, keys, route, reader)
    for route, reader, depth in (("main", "early", 2), ("optional", "model", 2), ("optional", "ideal", 2),
                                 ("main", "defer", 0), ("main", "model", 0), ("main", "model", 1),
                                 ("static", "model", 1), ("static", "ideal", 1),
                                 ("full", "model", 3), ("full", "ideal", 3)):
        table[f"{route}/{reader}/{depth}"] = stats(pred, keys, route, reader, depth)
    records = {k: per_project(pred, k) for k in keys}
    c = Counter()
    for r in records.values():
        for view in ("main", "masked", "alias"):
            c[view + "_first_" + r[view]["first"]] += 1
            c[view + "_switch"] += r[view]["both"]
            c[view + "_first_and_switch"] += r[view]["both"] and r[view]["first"] == "r"
            c[view + "_matched"] += sum(a == b for a, b in zip(r[view]["switch"], "ab"))
        for mode in ("topics", "lexical"):
            c[mode + "_both"] += r[mode] == ["0", "1"]
            c[mode + "_correct"] += sum(a == b for a, b in zip(r[mode], "01"))
        c["stop_when_impossible"] += sum(r["optional"][i] == "stop" for i in (0, 3))
        c["stop_when_possible"] += sum(r["optional"][i] == "stop" for i in (1, 2))
        c["optional_right"] += sum(a == b for a, b in zip(r["optional"], ["stop", "a", "b", "stop"]))
        c["optional_all"] += r["optional"] == ["stop", "a", "b", "stop"]
    fixed = max(pair_stats().values())
    return dict(n=len(keys), metrics=table, diagnostic=dict(c),
                primary=paired([r["main"]["coverage"] - fixed for r in records.values()], group),
                projects=records)


def costing(log):
    buckets = {}
    for b in log["batches"]:
        g = b["view"].split("-")[0]
        r = buckets.setdefault(g, Counter())
        for key in ("positions", "tokens", "padded", "seconds"):
            r[key] += b[key]
    return {k: dict(v, seconds=round(v["seconds"], 6)) for k, v in buckets.items()}


def evaluate():
    groups = split()
    groups["all"] = groups["main"] + groups["confirmation"]
    out = dict(split=split(), fixed_pairs=pair_stats(), optimum=optimal(START, 2)[0], models={})
    for name in MODELS:
        log = read(f"raw/{name}.json")
        pred, ties = decode(log)
        results = {g: analyze(pred, ks, g) for g, ks in groups.items()}
        passed = all(results[g]["primary"]["delta"] > 0 for g in groups) and results["all"]["primary"]["p"] < .05
        out["models"][name] = dict(results, passes=passed, ties=len(ties),
                                   costs=costing(log), load_s=round(log["load"], 6))
    return out


if __name__ == "__main__":
    from common import check
    check("runs.lock.json")
    save("results.json", evaluate())
