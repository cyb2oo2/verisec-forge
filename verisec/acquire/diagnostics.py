"""Extra pre-readout checks. None changes the locked route, primary test or scoring."""
from collections import Counter
from functools import lru_cache
from common import read, save, require, sha, check
from game import (START, WORLDS, DEFINITE, histories, available, outcomes, certificate,
                  consistent, observe, split, minimal)
from score import MODELS, decode, runs
from tasks import OBS, selected, titles
from receipt import decide


def receipt_audit():
    n = 0
    by_reason = Counter()
    for k in OBS:
        call, alt = selected(k)
        names = titles(k, "main")
        for h in sum(histories(), []):
            r = None if h[0] == "-" else dict(case=k, ref="register", active=[
                names[a] for i, a in enumerate("ab", 1) if int(h[0]) & i])
            claims = [dict(case=k, profile=names[a], expected=(call["actual"], alt)[int(h[i])], ref=names[a])
                      for i, a in enumerate("ab", 1) if h[i] != "-"]
            receipt = decide(dict(case=k, actual=call["actual"], register=r, claims=claims))
            y = receipt["decision"]
            if y == "defer":
                y = "conflict" if receipt["reason"] == "conflict" else "missing"
            require(y == certificate(h), (k, h, y))
            by_reason[receipt["reason"]] += 1
            n += 1
    return dict(count=n, reasons=dict(by_reason))


def tied_range(pred, ties, k, view):
    # Optimize over actual ties, allowing a different rule at each visible decision.
    # No decision is allowed to vary within one observational equivalence class.
    @lru_cache(None)
    def assess(h):
        if len(available(h)) == 2:
            z = int(certificate(h) in DEFINITE)
            return z, z
        key = k + "/" + view + "/" + h
        options = []
        for a in ties.get(key, [pred[key]]):
            ws = consistent(h)
            children = [assess(observe(h, a, w)) for w in ws]
            options.append([sum(r[i] for r in children) / len(ws) for i in range(2)])
        return min(x[0] for x in options), max(x[1] for x in options)
    return assess(START)


def audit_costs(log, ledger, pred, keys):
    records = log["records"]
    counts = ledger["counts"]
    require(sha({k: v["ids"] for k, v in records.items()}) == ledger["digests"], "token IDs")
    totals = Counter()
    for k, v in records.items():
        totals[v["batch"]] += counts[k]
    require(all(totals[i] == b["tokens"] for i, b in enumerate(log["batches"])), "batch totals")
    summary = {}
    for route in ("main", "masked", "alias", "static", "fixed", "random", "full"):
        tokens = Counter()
        for k in keys:
            for w, h, path, y in runs(pred, k, route, "model", depth=3 if route == "full" else 2):
                tokens["runs"] += 1
                if route in ("main", "masked", "alias"):
                    first = observe(START, path[0], w)
                    tokens["selector"] += counts[f"{k}/{route}/{START}"] + counts[f"{k}/{route}/{first}"]
                tokens["reader"] += counts[f"{k}/judge/{h}"]
        summary[route] = {x: round(tokens[x] / tokens["runs"], 3) for x in ("selector", "reader")}
    return summary


def supplementary():
    out = dict(checker=receipt_audit(), models={})
    keys = sorted(OBS)
    tokens = read("tokens.json")
    for m in MODELS:
        log = read("raw/" + m + ".json")
        pred, ties = decode(log)
        ranges = {}
        for view in ("main", "alias", "masked"):
            bounds = [tied_range(pred, ties, k, view) for k in keys]
            ranges[view] = [sum(r[i] for r in bounds) / len(keys) for i in (0, 1)]
        cost = audit_costs(log, tokens[m], pred, keys)
        rows = {}
        for route in ("main", "static", "full"):
            hist = Counter()
            for k in keys:
                for w, h, path, y in runs(pred, k, route, "model", 3 if route == "full" else 2):
                    hist["path_" + path] += 1
                    hist["label_" + y] += 1
                    if certificate(h) in DEFINITE:
                        hist["resolved"] += 1
                        hist["right"] += y == certificate(h)
                    elif y in DEFINITE:
                        hist["unsupported_" + y] += 1
                    if h[0] in ("1", "2") and certificate(h) in DEFINITE:
                        hist["one_live"] += 1
                        hist["one_live_correct"] += y == certificate(h)
            rows[route] = dict(hist)
        out["models"][m] = dict(path_tokens=cost, coverage_bounds=ranges, rows=rows,
                                ties=dict(Counter(key.split("/")[1] for key in ties)))
    return out


if __name__ == "__main__":
    check("runs.lock.json")
    save("supplement.json", supplementary())
