"""Secondary analysis of shared versus per-case caps, using visible states only."""
from collections import Counter
from common import check, read, save, require
from game import (WORLDS, START, split, observe, certificate, outcomes, minimal,
                  DEFINITE, truth)
from tasks import titles, registry
from score import MODELS, decode, summarize


def routes(k, w, flexible):
    h = observe(START, "r", w)
    path = "r"
    names = titles(k, "main")
    line = registry(h, names).split()
    wanted = [a for a in "ab" if names[a] in line]
    if flexible or len(wanted) == 1:
        for a in wanted:
            h = observe(h, a, w)
            path += a
    return h, path


def analyze(pred, keys, flexible, reader):
    for k in keys:
        for w in WORLDS:
            h, path = routes(k, w, flexible)
            if flexible:
                require(len(path) == len(minimal(w)) and len(outcomes(h)) == 1, "minimal form")
            y = pred[f"{k}/judge/{h}"] if reader == "model" else certificate(h)
            yield w, h, path, y


def compute():
    result = {}
    for model in MODELS:
        pred, _ = decode(read("raw/" + model + ".json"))
        groups = split()
        groups["all"] = groups["main"] + groups["confirmation"]
        result[model] = {}
        for group, keys in groups.items():
            rows = {}
            for flexible in (False, True):
                for reader in ("model", "ideal"):
                    data = list(analyze(pred, keys, flexible, reader))
                    r = summarize(data)
                    r["count_by_cost"] = dict(Counter(str(len(x[2])) for x in data))
                    require(r["queries"] == len(data) * (2 if flexible else 1.5), group)
                    rows[("pooled" if flexible else "hard") + "/" + reader] = r
            result[model][group] = rows
    return result


if __name__ == "__main__":
    check("runs.lock.json")
    save("budget.json", compute())
