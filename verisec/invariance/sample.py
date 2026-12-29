"""Deterministic owner-level matching based only on independent Go returns."""
import itertools
from common import *

PANEL = [(list(xs), t) for n in range(2, 9)
         for xs in itertools.combinations_with_replacement(range(3), n)
         for t in range(3) if xs.count(t) > 1]


def valid_answers(answers):
    return (type(answers) is list and len(answers) == len(PANEL)
            and all(type(y) is int and 0 <= y < len(xs) and xs[y] == t
                    for (xs, t), y in zip(PANEL, answers)))


def pairing(candidates, returns):
    possible = []
    ok = [k for k in sorted(candidates) if valid_answers(returns.get(k))]
    for i, a in enumerate(ok):
        for b in ok[:i]:
            x, y = candidates[a], candidates[b]
            if owner(x["repo"]) == owner(y["repo"]) or x["fingerprint"] == y["fingerprint"]:
                continue
            delta = [j for j, (u, v) in enumerate(zip(returns[a], returns[b])) if u != v]
            if delta:
                possible.append((-len(delta), sha(["pair", a, b]), a, b, delta))
    owners, bodies = set(), set()
    pairs = []
    for neg, key, a, b, delta in sorted(possible):
        attrs = [candidates[a], candidates[b]]
        people = set(owner(v["repo"]) for v in attrs)
        fingerprints = set(v["fingerprint"] for v in attrs)
        if owners & people or bodies & fingerprints:
            continue
        ids = sorted(delta, key=lambda j: sha(["query", key, j]))
        chosen = [ids[0]]
        # Prefer a second length when one is available.
        remain = [j for j in ids if len(PANEL[j][0]) != len(PANEL[ids[0]][0])]
        if len(ids) > 1:
            chosen.append((remain or ids[1:])[0])
        pairs.append(dict(id=key[:10], units=sorted([a, b], key=lambda u: sha(["side", u])),
                          disagreements=-neg, queries=chosen))
        owners.update(people)
        bodies.update(fingerprints)
        if len(pairs) == 12:
            break
    return pairs
