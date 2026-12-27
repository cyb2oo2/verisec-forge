"""Online stage sees exactly one candidate version. No reference, patch or outcome labels."""
import re
from design import CASES
from expressions import compile_expr, parse, truth

# A separate analyst comparator. The analyst saw the fixes while constructing this benchmark.
# Empty entries are deliberate. This is excluded from any attribution to the language model.
REVIEW = {
    "cursor":"P D a == x.index('|')",
    "calendar":"P R len(a) == 20 and a.endswith('Z')",
    "interval":"P D a == int(x[:-1]) / (60 if x.endswith('T') else 1)",
    "factor":"P D a == x * 0.5",
    "sentence":"M A T1 a == b",
    "angle":"M A T1 b == (a + 20) % 360",
    "epoch":"M D T1 b == a + 1000",
}

def shape(a):
    if type(a)==str:
        return re.sub(r"\d+","#",a)
    return "bool" if type(a)==bool else "number"

def trial(spec,groups,anchors):
    mode,t=spec["mode"],spec["t"]
    node=compile_expr(spec["expr"],mode)
    checks={}
    for g,group in enumerate(groups):
        for j in ([t] if t else range(3)):
            left,right=group[0] if t else group[j],group[j]
            loc=f"{g}.{j}"
            if "v" not in left or "v" not in right:
                checks[loc]="skip"
                continue
            try:
                checks[loc]="pass" if truth(node,dict(x=left["x"],a=left["v"],y=right["x"],b=right["v"])) else "fail"
            except Exception:
                checks[loc]="error"
    # Old examples are evidence for P only. A single anchor cannot verify a relation.
    calibration=[]
    if not t:
        for x,a in anchors:
            try:
                calibration.append(truth(node,dict(x=x,a=a)))
            except Exception:
                calibration.append(None)
    return checks,calibration

def decide(case,groups,policy,text=""):
    _,_,cards,anchors=CASES[case]
    decisions={}
    def add(name,status,**details):
        decisions[name]=dict(status=status,**details)
    if policy!="model":
        checks={f"{g}.{j}":"fail" if "exception" in d else "pass"
                for g,group in enumerate(groups) for j,d in enumerate(group)}
        add("exception","active",checks=checks)
    if policy in ("shape","hybrid") and anchors:
        expected={shape(a) for _,a in anchors}
        checks={f"{g}.{j}":"pass" if shape(d["v"]) in expected else "fail"
                for g,group in enumerate(groups) for j,d in enumerate(group) if "v" in d}
        add("shape","active",checks=checks)
    if policy=="review":
        text=REVIEW.get(case,"")
    if policy in ("model","hybrid","review"):
        for mode in "PM":
            spec=parse(text,mode)
            if spec["status"]!="valid":
                if policy!="review":
                    add(mode,spec["status"])
                continue
            checks,cal=trial(spec,groups,anchors)
            source_ok=spec["source"] in cards
            failures=[k for k,v in checks.items() if v=="fail"]
            why="active"
            if not ({"pass","fail"} & set(checks.values())):
                why="unusable"
            elif policy=="hybrid":
                if not source_ok:
                    why="missing_evidence"
                elif not all(cal):
                    why="contradicted"
                elif "error" in checks.values():
                    why="partial"
                elif failures and len({k[0] for k in failures})<2:
                    why="not_repeated"
            add(mode,why,spec=spec,checks=checks,calibration=cal,source_exists=source_ok)
    alerts={k:[l for l,v in r["checks"].items() if v=="fail"] for k,r in decisions.items()
            if r["status"]=="active" and "fail" in r["checks"].values()}
    assessed=any(v["status"]=="active" and k!="exception" for k,v in decisions.items())
    verdict="alarm" if alerts else "no_violation" if assessed else "abstain"
    return dict(verdict=verdict,alerts=alerts,rules=decisions)

def certify(before,reference):
    """Same named obligation, same input, and no failures or evaluation errors on the repaired suite."""
    verified=[]
    for name,locs in before["alerts"].items():
        r=reference["rules"].get(name,{})
        checks=r.get("checks",{})
        if checks and all(v=="pass" for v in checks.values()) and all(checks.get(l)=="pass" for l in locs):
            verified.append(name)
    return verified
