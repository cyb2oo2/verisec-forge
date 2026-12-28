"""Project-level paired counting. Fixed returns are opened only by the offline grader."""
from collections import Counter
from math import comb, sqrt
from common import read, save, require, sha
from evidence import CASES, split, VIEWS, visible
from predicate import parse, check_contract
from baselines import retrieval, induction, expert, validated, equal

MODELS = ("Q7", "Q1", "DS")
POLICIES = ("text", "static", "expert", "rules", "Q7", "Q1", "DS", "interface", "unrelated", "hybrid", "union")


def hypotheses():
    models = {}
    for m in MODELS:
        log = read(f"raw/{m}.json")
        require(len(log["rows"]) == len(CASES) * len(VIEWS), m)
        models[m] = {(row["case"], row["view"]): parse(row["text"], visible(row["case"], row["view"]))
                     for row in log["rows"]}
    out = {}
    for k in CASES:
        out[k] = {m: models[m][k, "full"] for m in MODELS}
        for v in ("interface", "unrelated"):
            out[k][v] = models["Q7"][k, v]
        out[k]["gate"] = validated(k, out[k]["Q7"])
    return out


def combine(*votes):
    for state in ("alarm", "pass", "error", "outside", "defer"):
        if state in votes:
            return state
    return "defer"


def predict(k, h, args, observed):
    if not observed["normal"]:
        return dict.fromkeys(POLICIES, "exception")
    r = observed["value"]
    p = dict(text=retrieval(k, args, r), static=induction(k, args, r), expert=expert(k, args, r))
    p["rules"] = combine(p["static"], p["expert"])
    for m in (*MODELS, "interface", "unrelated"):
        p[m] = check_contract(h[m], args, r)
    p["hybrid"] = combine(p["static"], p["Q7"] if h["gate"] else "defer")
    p["union"] = combine(p["rules"], p["Q7"] if h["gate"] else "defer")
    return p


def judge(k, h, cases):
    decisions = []
    for c in cases:
        old = predict(k, h, c["args"], c["before"])
        new = predict(k, h, c["args"], c["after"])
        stable = c["before"]["normal"] and c["after"]["normal"] and equal(c["before"]["value"], c["after"]["value"])
        decisions.append(dict(old=old, new=new, stable=stable, suite=c["suite"]))
    return decisions


def interval(n, d):
    if not d:
        return None
    z = 1.95996398454
    mid = (n+z*z/2)/(d+z*z)
    half = z*sqrt(n*(1-n/d)+z*z/4)/(d+z*z)
    return [round(max(0,mid-half),5), round(min(1,mid+half),5)]


def summary(keys, rows, cases, grounded):
    positive = [k for k in keys if cases[k]["kind"] == "repair"]
    result = {}
    for method in POLICIES:
        hits, alarm, clean, supported, fpfix, fpstable, repeat = [], [], [], [], [], [], []
        control = Counter()
        for k in keys:
            history = [d for d in rows[k] if d["suite"] == "history"]
            fixed = [d["new"][method] for d in history if d["new"][method] != "exception"]
            stable = [d["old"][method] for d in rows[k] if d["stable"] and d["suite"] == "novel"]
            if "alarm" in fixed:
                fpfix.append(k)
            if "alarm" in stable:
                fpstable.append(k)
            for group, votes in (("fixed",fixed), ("stable",stable)):
                control[group] += len(votes)
                control[group + "_alarm"] += votes.count("alarm")
                control[group + "_covered"] += votes.count("alarm") + votes.count("pass")
            if k not in positive:
                continue
            require(len(history) == 1, k)
            item = history[0]
            old, new = item["old"][method], item["new"][method]
            control["positive_" + old] += 1
            if old == "alarm":
                alarm.append(k)
            if old != "alarm" or new != "pass":
                continue
            hits.append(k)
            if any(d["suite"] == "novel" and not d["stable"] and d["old"][method] == "alarm"
                   and d["new"][method] == "pass" for d in rows[k]):
                repeat.append(k)
            if stable and k not in fpstable and k not in fpfix:
                clean.append(k)
                if method in MODELS and grounded[k][method]["support"] == "yes":
                    supported.append(k)
        result[method] = dict(n=len(positive), raw=alarm, hits=hits, clean=clean, supported=supported, novel_repeat=repeat,
                              misses=len(positive)-len(hits), fixed_alert=fpfix, stable_alert=fpstable, counts=dict(control),
                              paired_hit_interval=interval(len(hits),len(positive)))
    # Primary comparator is the union of the two static alarm sets.
    def strict(method):
        return set(result[method]["clean"])
    automatic = strict("static")
    baseline = automatic | strict("expert")
    model = set(result["Q7"]["supported"])
    static_alarm = set(result["rules"]["raw"])
    extra = sorted(model - static_alarm)
    wins, losses = len(model-baseline), len(baseline-model)
    n = wins + losses
    p = min(1, 2*sum(comb(n,j) for j in range(min(wins,losses)+1)) / 2**n)
    return dict(eligible=positive, policies=result, model_only=extra,
                additional_over_auto=sorted(model-set(result["static"]["raw"])),
                clean_static=sorted(baseline), clean_model_only=sorted(model-baseline),
                clean_static_only=sorted(baseline-model), sign_p=p, extra_interval=interval(len(extra),len(positive)))


def evaluate():
    h, support = hypotheses(), read("support.json")
    cases = read("adjudication.json")
    observations = read("observations.json")
    require(set(CASES) == set(cases) == set(observations) == set(support), "coverage")
    rows = {k: judge(k, h[k], observations[k]) for k in CASES}
    groups = {**split(), "all": list(CASES)}
    return dict(split=split(), kinds=dict(Counter(v["kind"] for v in cases.values())),
                hypotheses=h, decisions=rows,
                groups={g: summary(keys, rows, cases, support) for g,keys in groups.items()})


if __name__ == "__main__":
    from common import check
    check("judgments.lock.json")
    save("results.json", evaluate())
