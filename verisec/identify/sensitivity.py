"""Post-result diagnostics, never imported by primary scoring."""
from collections import Counter
from difflib import SequenceMatcher
import sys

from common import ROOT, read, save, sha, require, encode
from audit import EXPECT, classify
from theory import candidates


def literal_match(expected, options):
    def render(x):
        return x if isinstance(x,str) else encode(x).decode()
    a,b = [SequenceMatcher(None,render(expected),render(x),autojunk=False).find_longest_match().size
           for x in options]
    return [a,b], (2 if max(a,b)<2 or a==b else int(a<b))


def compute():
    a = read("audit.json")
    detail, groups = {}, {}
    for key, case in a["trials"].items():
        lengths, guess = literal_match(EXPECT[key.split("/")[0]], case["options"])
        detail[key]=dict(lengths=lengths,guess=guess,outcome=classify(guess,case["target"]))
    for g in ("same","fresh"):
        groups[g]=dict(Counter(v["outcome"] for key,v in detail.items() if key.endswith("/0")==(g=="same")))
    x = read("results.json")
    ablations = {}
    for m,b in x["models"].items():
        s=b["groups"]["strict"]["explicit"]
        paths={}
        for v in ("lex","model","mix","best","drop"):
            supported=[k for k in s["identified"] if set(candidates(k)) & set(b["cases"][k]["picks"][v])]
            paths[v]=dict(sufficient=supported,grounded=sorted(set(supported)&set(s["paths"][v]["raw"])))
        ablations[m]=paths
    return dict(trials=detail,groups=groups,any_one=ablations,
                residual={m:[j for j in b["counts"]["fresh"]["beyond_copy"] if detail[j]["outcome"]!="match"]
                          for m,b in a["models"].items()})


if __name__=="__main__":
    out=compute()
    if "--record" in sys.argv:
        require(not (ROOT/"sensitivity.json").exists(),"no overwrite")
        save("sensitivity.json",out)
    require(sha(read("sensitivity.json"))==sha(out),"sensitivity drift")
    print(out["groups"],out["residual"],out["any_one"])
