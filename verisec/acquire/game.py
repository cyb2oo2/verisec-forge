"""Finite partially observable decision problem. A history is the ONLY policy input."""
from functools import lru_cache
from itertools import product, combinations
import random
from common import read, sha, require

SEED = 815173
ACTIONS = "rabt"  # registry, profile one, profile two, repeat
LABELS = ("pass", "fail", "missing", "conflict")
DEFINITE = LABELS[:2]
START = "----"
WORLDS = tuple("".join(w) for w in product("0123", "01", "01", "x"))
# 0 neither, 1 only a, 2 only b, 3 both. 0 matching, 1 alternative.
# A repeat returns the same observable in every world.


def rng(*seed):
    return random.Random(sha([SEED, *seed]))


def split():
    keys = sorted(read("projects.json"))
    rng("split").shuffle(keys)
    return {"main": keys[:16], "confirmation": keys[16:]}


def truth(w):
    active = [w[i] for i in (1, 2) if int(w[0]) & i]
    if not active:
        return "missing"
    if len(set(active)) > 1:
        return "conflict"
    return DEFINITE[int(active[0])]


def available(h):
    return [name for name, c in zip(ACTIONS, h) if c == "-"]


def observe(h, action, world):
    i = ACTIONS.index(action)
    require(h[i] == "-" and world in consistent(h), "invalid acquisition")
    return h[:i] + world[i] + h[i + 1:]


@lru_cache(None)
def consistent(h):
    return tuple(w for w in WORLDS if all(x in ("-", y) for x, y in zip(h, w)))


@lru_cache(None)
def outcomes(h):
    return frozenset(truth(w) for w in consistent(h))


def certificate(h):
    possible = outcomes(h)
    return next(iter(possible)) if len(possible) == 1 else "missing"


def loss(w, h, y):
    if y in DEFINITE:
        return float(y != certificate(h))
    return 0.25 if truth(w) in DEFINITE else 0.0


def histories():
    levels = [{START}]
    for _ in range(2):
        levels.append({observe(h, a, w) for h in levels[-1] for w in consistent(h) for a in available(h)})
    levels.append({w[:3] + "-" for w in WORLDS})
    return [sorted(g) for g in levels]


def minimal(w):
    for size in range(5):
        for picks in combinations(ACTIONS, size):
            h = START
            for a in picks:
                h = observe(h, a, w)
            if len(outcomes(h)) == 1:
                return "".join(picks)
    raise AssertionError(w)


@lru_cache(None)
def optimal(h, budget):
    """Maximize certified decisive coverage. No access to the sampled world."""
    if not budget or not available(h):
        return float(certificate(h) in DEFINITE), None
    res = {}
    for a in available(h):
        ws = consistent(h)
        res[a] = sum(optimal(observe(h, a, w), budget - 1)[0] for w in ws) / len(ws)
    best = max(res, key=res.get)
    return res[best], best


def text_route(h, status, names):
    """Read the displayed active list. The grammar itself is a strong static baseline."""
    if "r" in available(h):
        return "r"
    for key in ("a", "b"):
        if names[key] in status.split() and key in available(h):
            return key
    return available(h)[0]


def pair_stats():
    out = {}
    for pair in combinations(ACTIONS, 2):
        labels = []
        for w in WORLDS:
            h = START
            for a in pair:
                h = observe(h, a, w)
            labels.append(certificate(h))
        out["".join(pair)] = sum(y in DEFINITE for y in labels) / len(labels)
    return out
