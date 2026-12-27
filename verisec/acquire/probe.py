"""Post-hoc interface probe. Reuse the frozen inference implementation without editing it."""
import sys
from collections import Counter
from pathlib import Path
import infer
from common import ROOT, check, read, save, require, sha
from tasks import judge, PROJECTS, selected, plain, options, placements
from game import split, certificate
from score import decode, MODELS

STATES = ("10--", "11--", "2-0-", "2-1-")


def questions(cache=None):
    data = {}
    for k in PROJECTS:
        row, other = selected(k)
        for h in STATES:
            q, opts = judge(k, h)
            binary = [(a, s) for a, s in opts if a in ("pass", "fail")]
            data[k + "/forced/" + h] = (q, binary)
            value = (row["actual"], other)[int(h[int(h[0])])]
            q = ("Compare two printed Python literals exactly. Are they identical or different?\n"
                 f"First: {row['actual']!r}\nSecond: {value!r}")
            data[k + "/literal/" + h] = (plain(q), options(k, "compare", ("pass", "fail"),
                                                      {"pass": "Identical", "fail": "Different"}))
    return data


def run(model):
    check("runs.lock.json")
    check("probe.lock.json")
    infer.corpus = questions

    def get(name):
        if name == "render.json":
            return read("probe.lock.json")
        return read(name)

    def locked(name):
        require(name == "protocol.lock.json", name)
        return check("probe.lock.json")

    infer.read = get
    infer.check = locked
    infer.run(model, None, ROOT / "probe" / (model + ".json"), False)


def inspect():
    check("probe-runs.lock.json")
    digest = check("probe.lock.json")
    tasks = questions()
    require(sha(tasks) == read("probe.lock.json")["tasks"], "changed probe")
    results = {}
    for model in MODELS:
        base, base_ties = decode(read("raw/" + model + ".json"))
        log = read("probe/" + model + ".json")
        require(log["protocol"] == digest and log["model"] == model, "probe digest")
        require(set(log["records"]) == set(tasks) and len(tasks) == 192, model)
        pred, ties = dict(base), dict(base_ties)
        for key, (_, opts) in tasks.items():
            table = log["records"][key]["scores"]
            require(len(table) == 2 and all(len(row) == 2 for row in table), key)
            z = {a: 0 for a, _ in opts}
            for o, row in zip(placements(opts), table):
                for (a, _), value in zip(o, row):
                    z[a] += value
            pred[key] = max(z, key=z.get)
            if len(set(z.values())) == 1:
                ties[key] = True
        groups = split()
        groups["all"] = groups["main"] + groups["confirmation"]
        summary = {}
        for g, keys in groups.items():
            summary[g] = {}
            for view in ("judge", "forced", "literal"):
                c = Counter()
                for k in keys:
                    good = []
                    for h in STATES:
                        key = f"{k}/{view}/{h}"
                        y = certificate(h)
                        c[y] += pred[key] == y
                        c["ties"] += key in ties
                        good.append(pred[key] == y)
                    c["pairs"] += int(all(good[:2])) + int(all(good[2:]))
                    c["complete"] += all(good)
                summary[g][view] = dict(c)
        summary["cost"] = dict(load=round(log["load"], 6),
                               seconds=round(sum(b["seconds"] for b in log["batches"]), 6),
                               tokens=sum(b["tokens"] for b in log["batches"]))
        results[model] = summary
    return results


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd in MODELS:
        run(cmd)
    elif cmd == "freeze":
        require(not (ROOT / "probe.lock.json").exists(), "refuse overwrite")
        save("probe.lock.json", dict(tasks=sha(questions()), files={k: sha((ROOT / k).read_bytes())
             for k in ("probe.py", "READOUT.md", "protocol.lock.json", "runs.lock.json", "results.json")}))
    elif cmd == "seal":
        require(not (ROOT / "probe-runs.lock.json").exists(), "refuse overwrite")
        paths = ["probe/" + m + ".json" for m in MODELS]
        save("probe-runs.lock.json", dict(files={k: sha((ROOT / k).read_bytes()) for k in paths}))
    elif cmd == "score":
        save("interface.json", inspect())
    elif cmd == "verify":
        require(sha(inspect()) == sha(read("interface.json")), "interface drift")
        print("Replayed 576 additional interface probes")
    else:
        raise SystemExit(cmd)
