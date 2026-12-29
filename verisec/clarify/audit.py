"""Independent consistency checks on supplementary diagnostics and the JSON question planner."""
from itertools import permutations
from pathlib import Path
import sys
from ask import suggest
from bench import run
from diagnostics import compute
from family import Panel,PROJECTS,CLOSED,OLD,TARGETS
from holdout import analyze,replay
from score import records
from utils import require,check,read,sha,json


def test_planner():
    data=records()
    total=0
    for k in PROJECTS:
        p=Panel(k,data)
        if not p.eligible:continue
        for t in TARGETS:
            for mode in (CLOSED,OLD):
                s=p.space(t,mode)
                def cell(j,i):
                    x=s.values[j][s.at(i,j)]
                    return {} if x is None else dict(value=json.loads(x))
                rows=[[cell(j,i) for j in s.axes] for i in s.population]
                for n in (0,1,2):
                    for asked in permutations(s.menu,n):
                        left=s.survivors(asked)
                        answer=suggest(dict(questions=list(map(str,s.menu)),rows=rows,
                            answers={str(q):json.loads(p.y[q]) for q in asked}))
                        require(answer["survivors"]==len(left),k)
                        require((answer["status"]=="conditional") == (s.verdict(left)!="defer"),k)
                        if "prediction" in answer:
                            from family import receipt
                            require({receipt(answer["prediction"])}==s.outcomes(left),k)
                        for a in answer["ranking"]:
                            require(abs(a["bits"]-s.information(left,int(a["question"])))<1e-8,k)
                        total+=1
    return total


if __name__=="__main__":
    check("release")
    check("holdout")
    require(sha(analyze(read("reserve.json")))==sha(read("stress.json")),"reserve")
    require(sha(compute())==sha(read("feedback.json")),"controls")
    if len(sys.argv)>1:
        require(sha(replay(Path(sys.argv[1])))==sha(read("reserve.json")),"supplementary sources")
    print("Verified supplemental studies and",test_planner(),"planner states.")
