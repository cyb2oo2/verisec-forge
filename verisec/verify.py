"""Stdlib-only offline review. Recompute scores, then audit ground truth independently."""
from datetime import datetime
from pathlib import Path
import calendar
import sys
from core import ROOT,read,digest,check
from design import CASES
from expressions import compile_expr,truth,parse
from policies import decide,certify
from score import score,SILENT,DIRECT
from analysis import summary
from executor import author_checks

def expected(k,x):
    """Analytic cross-check restricted to the domain in design.py, never used for online decisions."""
    if k=="cursor":
        return x.index("|")
    if k=="calendar":
        return x[:19]+"Z"
    if k=="clock":
        return max(-x,0)
    if k=="sentence":
        return True
    if k=="interval":
        return float(x[:-1])/(60 if x[-1]=="T" else 1)
    if k=="archive":
        return x.rstrip("\0/ ")
    if k=="factor":
        return x//2
    if k=="angle":
        return sum(x)%360
    if k=="memory":
        for power,label in [(3,"G"),(2,"M"),(1,"K")]:
            scale=1024**power
            if x>=scale or power==1:
                return f"{(x+scale-1)//scale}{label}"
    if k=="epoch":
        return 1000.0*calendar.timegm(datetime.fromisoformat(x[:19]).timetuple())
    raise ValueError(k)

def audit():
    origins=read("origins.json")["projects"]
    prior=set(read("excluded.json"))
    assert len({d["repo"] for d in origins.values()})==len(CASES)==10
    assert all(digest(o["normalized"].encode()) not in prior for o in origins.values())
    audit=read("source_audit.json")
    assert len(audit["spans"])==sum(len(r[2]) for r in CASES.values())==23
    for row in audit["spans"]:
        k=row["case"]
        o=origins[k]
        f,start,end,_=CASES[k][2][row["card"]]
        assert row["link"]==f"https://github.com/{o['repo']}/blob/{o['base']}/{o['files'][f]['path']}#L{start}-L{end}"
    obs=read("observations.json")
    for k,(x,y,note) in author_checks().items():
        a=obs["audit"][k]
        assert a["note"]==note and a["base"]["x"]==a["fixed"]["x"]==x
        assert digest(y)==digest(a["expected"])==digest(expected(k,x))
    n=0
    for t in obs["trials"]:
        for k,p in t.items():
            for group in p["fixed"]:
                for d in group:
                    assert digest(expected(k,d["x"]))==digest(d["v"]),(k,d)
                    n+=1
    assert n==540
    for k,rows in obs["anchors"].items():
        assert [[r["base"]["x"],r["expected"]] for r in rows]==CASES[k][3]
    conflicts=[(k,r["fixed"]["x"]) for k,rows in obs["anchors"].items()
        for r in rows if r["fixed"]["v"]!=r["expected"]]
    assert conflicts==[("memory",12345678)]
    assert sum(len(r) for r in obs["anchors"].values())==13
    print(f"Checked {n} reference outputs, 10 author targets, 23 evidence links and 13 prior examples.")

def tests():
    for expr in ("a.__class__ == int","a == open('z')","a == x**999999","a == (lambda: 1)()",
                 "a == [n for n in x]","a == __import__('sys')","a == x.pop()","x > 0"):
        assert parse("P I "+expr,"P")["status"]=="invalid"
    assert parse("P I True\nP I a==x","P")["status"]=="format"
    assert parse("M ?","M")["status"]=="abstain"
    assert parse("M I T2 a == x","M")["status"]=="invalid"
    assert truth(compile_expr("type(a) == int and a == x/2","P"),dict(x=6,a=3))
    assert not truth(compile_expr("type(a) == int and a == x/2","P"),dict(x=6,a=3.0))
    def grid(values):
        return [[dict(x=i,v=v) for i,v in enumerate(row)] for row in values]
    a=grid([[1,2,1],[1,2,1]])
    b=grid([[1,1,1],[1,1,1]])
    once=grid([[1,1,1],[1,2,1]])
    text="M D T1 b == a"
    def d(groups,clause=text):
        return decide("cursor",groups,"hybrid",clause)
    assert certify(d(a),d(b))==["M"] and certify(d(a),d(a))==[]
    assert not d(once)["alerts"] and not d(a,"M I T1 b == a")["alerts"]
    assert d(a,"P D a > 99")["rules"]["P"]["status"]=="contradicted"
    assert decide("clock",b,"model","P ?\nM ?")["verdict"]=="abstain"

def compensated(values):
    """Reproduce the recorded Python 3.13 compensated float sum on 3.11."""
    total=error=0.0
    for x in values:
        updated=total+x
        # statistics.mean can return exact integers for uniform outcomes. The
        # 3.13 mixed sum adds those directly, compensating only float terms.
        if type(x) is float:
            error+=(total-updated)+x if abs(total)>=abs(x) else (x-updated)+total
        total=updated
    return total+error

def main():
    if not __debug__:
        raise RuntimeError("Run without Python optimization flags")
    for lock in ("protocol","decisions","supplement","routes","order","release"):
        check(lock+".lock.json")
    tests()
    audit()
    result,details,_=score()
    # Python 3.11 and 3.13 differ in float summation. Reconstruct only the random
    # aggregate expectations from their retained per-project values. No epsilon.
    for entry in result["random"].values():
        for field in ("certified","fp","raw","silent","direct"):
            scope={"silent":SILENT,"direct":DIRECT}.get(field,CASES)
            measure="certified" if field in ("silent","direct") else field
            entry[field]=compensated(row[measure] for row in entry["cases"] if row["case"] in scope)
    assert digest(result)==digest(read("results.json"))
    assert digest(details)==digest(read("decisions.json"))
    assert digest(summary())==digest(read("sensitivity.json"))
    print("PASS. 45 policy configurations, 9 slates, exact random comparators and order reversal.")

if __name__=="__main__":
    main()
