"""Post-hoc recombination, never used in the locked primary policy."""
from collections import Counter
from common import check, read, save, require
from game import split, certificate, DEFINITE
from budget import routes
from game import WORLDS
from score import MODELS, summarize, decode
from probe import questions
from tasks import placements, judge


def calculate():
    check("probe-runs.lock.json")
    extra = questions()
    out = {}
    groups = split()
    groups["all"] = groups["main"] + groups["confirmation"]
    for m in MODELS:
        base = read("raw/" + m + ".json")
        binary = read("probe/" + m + ".json")
        original, _ = decode(base)
        out[m] = {}
        for g, keys in groups.items():
            policies = {k: [] for k in ("original", "rerank", "binary", "exact")}
            ties = Counter()
            for k in keys:
                for w in WORLDS:
                    h, path = routes(k, w, False)
                    choice = {s: "missing" for s in policies}
                    # Decide whether a verdict is possible solely by membership of one live source.
                    if h[0] in ("1", "2"):
                        key = k + "/judge/" + h
                        choice["original"] = original[key]
                        choice["exact"] = certificate(h)
                        for route, log, view in (("rerank", base, "judge"), ("binary", binary, "forced")):
                            key = k + "/" + view + "/" + h
                            menu = judge(k, h)[1] if view == "judge" else extra[key][1]
                            scores = {a: 0 for a, _ in menu if a in DEFINITE}
                            for row, opts in zip(log["records"][key]["scores"], placements(menu)):
                                for (a, _), z in zip(opts, row):
                                    if a in scores:
                                        scores[a] += z
                            choice[route] = max(scores, key=scores.get)
                            ties[route] += len(set(scores.values())) == 1
                    for route, y in choice.items():
                        policies[route].append((w, h, path, y))
            out[m][g] = {}
            for route, rows in policies.items():
                r = summarize(rows)
                require(r["queries"] == len(rows)*1.5 and r["unsafe"] == 0, "gate")
                complete = sum(all(y == certificate(h) for _, h, _, y in rows[i:i+16])
                               for i in range(0, len(rows), 16))
                out[m][g][route] = dict(r, ties=ties[route], all_single_profile_contrasts=complete)
    return out


if __name__ == "__main__":
    save("gated.json", calculate())
