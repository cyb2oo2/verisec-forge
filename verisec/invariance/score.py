"""Frozen paired estimands, assignment sensitivity and loss accounting."""
from collections import Counter, defaultdict
import math
from tasks import *

READERS = ("slash_split", "slash_native", "hash_native", "space_split", "space_native",
           "ABC_hash", "balanced", "agreement", "free")
BASELINES = ("constant", "first", "mid", "static", "bounds")


def choice(row, alphabet, j, key, native):
    mapping = MAPS[j]
    merged = native and len(row) == 3
    scores = row[2] if merged else [row[0] + v for v in row[1]]
    require(len(scores)==3 and all(math.isfinite(z) for z in scores), "scores")
    terminal = [(alphabet["joined"][key][a][0] if merged else alphabet["codes"][a]) for a in mapping]
    i = max(range(3),key=lambda h:(scores[h], -terminal[h]))
    s = [math.exp(v-max(scores)) for v in scores]
    return LETTERS[i], scores.count(max(scores))>1, [v/sum(s) for v in s]


def parse_free(text):
    record = re.fullmatch(r"37[/# ]([YN?])",text.strip())
    return record[1] if record else "!"


def decode(raw, k):
    alphabet = raw["alphabet"]
    data = raw["rows"][k]
    picks, ties, probs = {}, {}, []
    for key in SEPS:
        for mode in ("split", "native"):
            v = [choice(row[key], alphabet, j, key, mode=="native") for j,row in enumerate(data)]
            lane = key+"_"+mode
            picks[lane] = "".join(o[0] for o in v)
            ties[lane] = [o[1] for o in v]
            if lane=="hash_native":
                probs = [math.fsum(x)/6 for x in zip(*(z[2] for z in v[1:]))]
    pred = {name:seq[0] for name,seq in picks.items()}
    pred["ABC_hash"] = picks["hash_native"][1]
    pred["balanced"] = LETTERS[probs.index(max(probs))] if probs.count(max(probs))==1 else "?"
    pred["agreement"] = pred["balanced"] if all(pred[a+"_native"]==pred["balanced"] for a in SEPS) else "?"
    pred["free"] = parse_free(raw["free"][k][0])
    return dict(pred=pred, flags=ties, codes=picks, pooled=probs)


def blocksets(qs):
    blocks = defaultdict(dict)
    for q in qs:
        blocks[q["group"]][q["id"]] = q
    return blocks


def summary(qs, truth, pred):
    blocks = blocksets(qs)
    ids = [q["id"] for q in qs]
    y = Counter(truth[k]+pred[k] for k in ids)
    require(sum(y.values())==len(blocks)*3, "balanced counts")
    return dict(n=len(qs), correct=sum(y[v+v] for v in LETTERS), blocks=len(blocks),
                complete=sum(all(truth[k]==pred[k] for k in z) for z in blocks.values()),
                yes=y["YY"], no=y["NN"], unknown=y["??"], missed_yes=len(blocks)-y["YY"],
                false_yes=y["NY"], refusal=y["N?"]+y["Y?"], false_commit=y["?Y"]+y["?N"],
                decided=sum(n for key,n in y.items() if key[1] in "YN"),
                decided_correct=y["YY"]+y["NN"], invalid=sum(y[c+"!"] for c in LETTERS), matrix=dict(y))


def swapping(qs, truth, pred):
    pair_scores = defaultdict(list)
    matched = swapped = correct_pairs = reversed_pairs = changed = 0
    for group,rows in blocksets(qs).items():
        a, b = sorted([k for k in rows if truth[k]!="?"],key=lambda k:truth[k],reverse=True)
        require(truth[a]=="Y" and truth[b]=="N" and rows[a]["unit"]!=rows[b]["unit"], "opposite returns")
        direct = int(pred[a]=="Y")+int(pred[b]=="N")
        opposite = int(pred[b]=="Y")+int(pred[a]=="N")
        matched += direct
        swapped += opposite
        correct_pairs += direct==2
        reversed_pairs += opposite==2
        changed += pred[a]!=pred[b]
        pair_scores[rows[a]["pair"]].append(direct-opposite)
    sums = {k:sum(v) for k,v in pair_scores.items()}
    d = matched-swapped
    require(sum(sums.values())==d, "pairing")
    null = Counter(sum(a*b for a,b in zip(signs,sums.values()))
                   for signs in itertools.product((-1,1),repeat=len(sums)))
    return dict(n=2*len(blocksets(qs)), matched=matched, swapped=swapped,
                correct_pairs=correct_pairs, reversed_pairs=reversed_pairs, changed=changed,
                delta=d, by_owner_pair=sums, permutations=sum(null.values()),
                tail=sum(v for z,v in null.items() if abs(z)>=abs(d))/sum(null.values()))


def static(qs, truth):
    half = read("catalog.json")["heuristic"]
    edges = read("catalog.json")["edges"]
    pred = {a:{} for a in BASELINES}
    for q in qs:
        k = q["id"]
        x, t, u = q["x"], q["key"], q["unit"]
        if u=="hidden":
            for a in BASELINES:
                pred[a][k] = "?"
            continue
        mid = estimate(x,t,half[u])
        boundary = {"first":x.index(t), "last":len(x)-1-x[::-1].index(t), "mid":mid}
        for a,pos in (("constant",q["claim"]), ("first",x.index(t)),
                      ("mid",estimate(x,t,False)), ("static",mid), ("bounds",boundary[edges[u]])):
            pred[a][k] = "Y" if pos==q["claim"] else "N"
    return {a:swapping(qs,truth,pred[a]) for a in BASELINES}


def contrast(ids, truth, decoded, key):
    c = Counter()
    transitions = Counter()
    for k in ids:
        row = decoded[k]
        left = key+"_split"
        right = key+"_native"
        v,w = row["codes"][left],row["codes"][right]
        a,b = v[0],w[0]
        transitions[a+b]+=1
        tie = row["flags"][left][0] or row["flags"][right][0]
        c["tie"]+=tie
        c["flip"]+=a!=b
        c["without_tie"]+=not tie
        c["flip_without_tie"]+=(not tie and a!=b)
        c["gained"]+=a!=truth[k] and b==truth[k]
        c["lost"]+=a==truth[k] and b!=truth[k]
        c["wrong_both_different"]+=a!=b and truth[k] not in (a,b)
        c["stable_wrong"]+=a==b and a!=truth[k]
        c["stable_right"]+=a==b==truth[k]
        c["abc_flip"]+=sum(x!=y for x,y in zip(v[1:],w[1:]))
        c["permutation_unstable"]+=len(set(w[1:]))>1
        c["permutation_stable_wrong"]+=len(set(w[1:]))==1 and w[1]!=truth[k]
    require(c["flip"]==c["lost"]+c["gained"]+c["wrong_both_different"], "transition")
    return dict(n=len(ids), transitions=dict(transitions), **c)


def analysis(qs, truth, decoded):
    ids = [q["id"] for q in qs]
    preds = {a:{k:decoded[k]["pred"][a] for k in ids} for a in READERS}
    surface = [set(preds[b+"_native"][k] for b in SEPS) for k in ids]
    data = dict(segmentation={b:contrast(ids,truth,decoded,b) for b in SEPS},
                separator_changed=sum(len(s)>1 for s in surface),
                separator_stable_wrong=sum(len(s)==1 and truth[k] not in s for k,s in zip(ids,surface)),
                outcomes={a:summary(qs,truth,p) for a,p in preds.items()})
    if qs[0]["task"]=="go":
        data["paired"]={a:swapping(qs,truth,p) for a,p in preds.items()}
    return data


def budget(raw):
    cost = {}
    for mode in ("forced","free"):
        b = [z for z in raw["batches"] if z[0]==mode]
        cost[mode] = dict(passes=sum(v[1] for v in b), padded=sum(v[1]*v[2] for v in b),
                          seconds=round(sum(v[3] for v in b),4))
    cost.update(generated=sum(x[1] for x in raw["free"].values()),wall=round(raw["wall"],4),
                load=round(raw["load"],4),peak=raw["peak"])
    return cost


def compute():
    qs,truth = questions()
    output = {}
    real = [q for q in qs if q["task"]=="go"]
    for model in MODELS:
        z = read("raw/"+model+".json")
        decoded = {k:decode(z,k) for k in truth}
        panels = {t:analysis([q for q in qs if q["task"]==t],truth,decoded)
                  for t in ("literal","lists","go")}
        for data in panels.values():
            for key in (("hash","slash") if model=="DS" else ("hash",)):
                require(data["segmentation"][key]["flip"]==data["segmentation"][key]["abc_flip"]==0, "identity control")
        output[model] = dict(panels=panels,cost=budget(z))
    return dict(baselines=static(real,truth), models=output)


if __name__=="__main__":
    data = compute()
    if "--check" in sys.argv:
        require(data==read("results.json"),"results drift")
    else:
        save("results.json",data)
    for m,r in data["models"].items():
        print(m, [(t,d["segmentation"]["slash"]["flip"],d["outcomes"]["balanced"]["correct"])
                  for t,d in r["panels"].items()],r["panels"]["go"]["paired"]["balanced"])
