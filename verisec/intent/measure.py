"""Host timing of applying the frozen checks. No target execution or model loading."""
from statistics import median
from time import perf_counter_ns
from common import ROOT, read, save, check, require
from baselines import retrieval, induction, expert, validated
from score import hypotheses, check_contract, combine


def measure():
    h=hypotheses()
    rows=[(k,r["args"],r[s]["value"]) for k,cases in read("observations.json").items()
          for r in cases for s in ("before","after") if r[s]["normal"]]
    def q7(k,a,x):
        return check_contract(h[k]["Q7"],a,x)
    def hybrid(k,a,x):
        return combine(induction(k,a,x),q7(k,a,x) if h[k]["gate"] else "defer")
    def gate():
        return [validated(k,p["Q7"]) for k,p in h.items()]
    def timeit(callback):
        callback()
        samples=[]
        for _ in range(31):
            start=perf_counter_ns()
            callback()
            samples.append(perf_counter_ns()-start)
        return dict(median_ns=median(samples),ns=samples)
    return dict(rows=len(rows),gate=timeit(gate),checks={
        name:timeit(lambda:[fn(*r) for r in rows])
        for name,fn in (("text",retrieval),("static",induction),("expert",expert),("Q7",q7),("hybrid",hybrid))})


if __name__=="__main__":
    import sys
    check("judgments.lock.json")
    cost=measure()
    if "--record" in sys.argv:
        require(not (ROOT/"cost.json").exists(),"no overwrite")
        save("cost.json",cost)
    print(cost["rows"], "observations", {k:x["median_ns"] for k,x in cost["checks"].items()})
