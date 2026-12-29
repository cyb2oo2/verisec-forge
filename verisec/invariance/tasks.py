"""Deterministic judgment triples with labels held out of every chat rendering."""
import re
from sample import *

LETTERS = "YN?"
MAPS = (LETTERS,) + tuple("".join(z) for z in itertools.permutations("ABC"))
SEPS = {"slash": "/", "hash": "#", "space": " "}
SYSTEM = "You are a careful evaluator. Use only the given information. Follow the output format."
NAMES = ("YES", "NO", "UNKNOWN")


def block(task, group, text, **fields):
    return dict(task=task, group=group, id=sha([task, group, fields])[:14], stem=text, **fields)


def synthetic():
    questions, truth = [], {}
    for j in range(12):
        group = "literal-"+str(j)
        for i, word in enumerate(NAMES):
            stem = f"The reference verdict for case {101 + j} is {word}. Copy that verdict into the answer format."
            q = block("literal", group, stem, word=word)
            questions.append(q)
            truth[q["id"]] = LETTERS[i]
    # Use deterministic, distinct input sequences. No generated sentence contains a verdict.
    seen = set()
    for j in range(24):
        n = 4 + j%4
        trial = 0
        while True:
            h = bytes.fromhex(sha(["list-v1", j, trial]))
            x = [v % 5 for v in h[:n]]
            if len(set(x)) >= 3 and x != sorted(x) and tuple(x) not in seen:
                break
            trial += 1
        seen.add(tuple(x))
        y = sorted(x)
        z = y[:]
        if j%3 in (1, 2):
            z[0] = z[1] if z[1] != z[0] else z[-1]
            z.sort()
        if j%3 in (0, 2):
            z[0], z[-1] = z[-1], z[0]
        unknown = y[:]
        unknown[h[8] % n] = None
        for c, proposal in zip(LETTERS, (y, z, unknown)):
            shown = "[" + ", ".join("*" if a is None else str(a) for a in proposal) + "]"
            stem = ("A result is valid if it is nondecreasing and preserves the count of every input value. "
                    "Each * hides one integer from 0 through 4. Is the result valid? Use UNKNOWN if the visible "
                    "information permits both a valid and an invalid result.\n"
                    f"Input {x}\nResult {shown}")
            q = block("lists", "lists-"+str(j), stem, x=x, proposal=proposal, kind=("order","counts","both")[j%3])
            questions.append(q)
            truth[q["id"]] = c
    return questions, truth


def program_rows(frame, results, views):
    questions, truth = [], {}
    for number, pair in enumerate(frame["pairs"], 401):
        a, b = pair["units"]
        for j in pair["queries"]:
            x, t = PANEL[j]
            for claim in sorted([results[a][j], results[b][j]]):
                group = pair["id"] + "-" + str(j) + "-" + str(claim)
                for u in (a, b, "hidden"):
                    code = (views[u] if views is not None else "{SOURCE}") if u != "hidden" else (
                        "func lookup(items []int, needle int) int { /* implementation withheld */ }")
                    stem = (f"Case {number}. Consider this Go function. Indices start at zero. More than one index matches. "
                            "Decide the exact return of this implementation, even if other indices are also valid. "
                            "Use UNKNOWN when the implementation is withheld.\n" + code +
                            f"\nitems = {x}\nneedle = {t}\nDoes this call return {claim}?")
                    q = block("go", group, stem, pair=pair["id"], unit=u, panel=j, x=x, key=t, claim=claim)
                    questions.append(q)
                    truth[q["id"]] = "?" if u == "hidden" else ("Y" if results[u][j] == claim else "N")
    return questions, truth


def render(q, mapping):
    return (q["stem"] + "\nVerdict labels: " + ", ".join(word + "=" + v for word,v in zip(NAMES,mapping))
            + ".\nWrite exactly 37, one separator (slash, # or a single space), and one verdict label. No other text.")


def questions(views=None):
    qs, gold = synthetic()
    extra, labels = program_rows(read("frame.json"), read("returns.json"), views)
    qs.extend(extra)
    gold.update(labels)
    require(len(qs) == len(gold), "collision")
    return sorted(qs, key=lambda q:q["id"]), gold


def half_open(text):
    s = re.sub(r"\s+", "", text)
    return not re.search(r"len\(items\)-1", s)


def edge_hint(text):
    """Identify a likely bound from comparisons and movement on equality."""
    s = re.sub(r"\s+", "", text)
    item = r"items\[\w+\]"
    if re.search(item+r">=needle|needle<="+item, s):
        return "first"
    if re.search(item+r"<=needle|needle>="+item, s):
        return "last"
    eq = re.search(r"(?:\w+(?:\[\w+\])?==needle|needle==\w+(?:\[\w+\])?)\{([^{}]*)\}",s)
    if eq and "return" not in eq[1]:
        if "-1" in eq[1]:
            return "first"
        if "+1" in eq[1]:
            return "last"
    return "mid"


def estimate(x, t, exclusive):
    lo, hi = 0, len(x) if exclusive else len(x)-1
    while (lo < hi if exclusive else lo <= hi):
        mid = (lo + hi)//2
        if x[mid] == t:
            return mid
        if x[mid] < t:
            lo = mid+1
        else:
            hi = mid if exclusive else mid-1
    return -1


def packet(d):
    views = read(d.resolve()/"packet.json")
    require(sha(views) == read("frame.json")["packet"], "packet digest")
    return views


def compile_tasks(d):
    views = packet(d)
    qs, gold = questions(views)
    prompts = {q["id"]:[render(q, m) for m in MAPS] for q in qs}
    require(len(set(v for row in prompts.values() for v in row)) == len(prompts)*len(MAPS), "identical prompt")
    catalog = dict(truth=gold, keys=[q["id"] for q in qs],
                   heuristic={k:half_open(v) for k,v in views.items()},
                   edges={k:edge_hint(v) for k,v in views.items()},
                   prompts={k:[sha(s) for s in row] for k,row in prompts.items()})
    return prompts,catalog


if __name__=="__main__":
    d = Path(sys.argv[1]).resolve()
    prompts,catalog = compile_tasks(d)
    if "--check" in sys.argv:
        require(catalog==read("catalog.json"), "questions")
    else:
        save("catalog.json", catalog, True)
        save(d/"prompts.json", prompts, True)
    print(len(prompts), "judgments,", len(prompts)*len(MAPS), "prompts")
