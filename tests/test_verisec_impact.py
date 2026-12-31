"""Falsification and transport checks for conditional change and execution budgets."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "verisec" / "impact"


def run(*argv):
    return subprocess.run([sys.executable, "-B", "-S", *argv], cwd=ROOT,
                          stdout=subprocess.PIPE, check=True).stdout


def read(path):
    return json.loads((ROOT / path).read_bytes())


def test_impact_frozen_outcomes_and_independent_tails():
    assert run("verify.py").count(b"owner contrasts") == 4


def test_impact_publication_and_viewer():
    assert b"explore.html" in run("publish.py", "--check")
    html = (ROOT / "explore.html").read_text(encoding="utf8")
    view = json.loads(html.split('id="records">', 1)[1].split("</script>", 1)[0])
    assert len(view["cases"]) == 30
    assert len(view["curve"]) == 16
    for m in ("Q7", "Q3", "N2", "DS"):
        raw = read(f"raw/{m}.json")["answers"]
        for case in view["cases"]:
            for row in case["pool"]:
                assert row["predictions"][m][0] == raw[row["id"]][0]
    assert view["curve"]["16"]["maximum_hits"] == view["curve"]["16"]["changed"]


def test_impact_gold_reversed_and_blind_responses():
    run("-c", """
from endpoints import *
b=read('panel.json')['selected'][0]['blocks'][0]
def answers(reverse=False):
    pred={}
    for i in range(2):
        for j in range(2):
            y=b['change'] if i==b['live'] and j!=reverse else b['base']
            pred[key(b['id'],i,'full',j)]=[str(y),[],[0]*10,3]
            pred[key(b['id'],i,'blind',j)]=[str(b['base']),[],[0]*10,3]
    return pred
z=block(answers(),b,'full')
assert z['gain']==2 and z['complete']==1 and z['live']==1 and z['silent']==0
rev=block(answers(True),b,'full')
assert rev['gain']==-2 and rev['reverse']==1 and rev['complete']==0
blind=block(answers(),b,'blind')
assert blind['gain']==0 and blind['complete']==0 and blind['pick2']==1
bad=answers()
bad[key(b['id'],b['live'],'full',0)][0]='not a number'
assert block(bad,b,'full')['invalid']==1 and block(bad,b,'full')['complete']==0
""")


def test_impact_expected_ties_against_all_permutations():
    run("-c", """
from itertools import permutations
from fractions import Fraction
from budget import cutoff
from endpoints import credit
x=[1,0,0,0,0]
y=[False,True,False,True,False]
for k in range(1,6):
    brute=[sum(y[i] for i in sorted(perm,key=lambda i:-x[i])[:k]) for perm in permutations(range(5))]
    hits,found=cutoff(x,y,k)
    assert hits==credit(x,y,k)==Fraction(sum(brute),len(brute))
    assert found==Fraction(sum(bool(z) for z in brute),len(brute))
""")


def test_impact_cheap_probe_propagates_only_the_original_operator():
    run("-c", """
from panel import instrument
from changes import variants
src='def evaluate(items):\\n    s = 0\\n    for v in items:\\n        s = s + v - 1\\n    return s'
alts=list(variants(src))
assert len(alts)==1
fn=instrument(src,alts[0][1])
assert fn([3,5])==(6,[4,4,20])
""")


def test_impact_portable_budget_guards():
    run("-c", """
from budget import assess
from rank_run import validate
import json
r={'id':'x','group':'a','changed':False,'scores':{'model':0.5}}
u=json.dumps(r)
assert assess([u],1)['policies']['uniform']['recall'] is None
for x in ([u,u],[json.dumps(dict(r,changed=1))],[json.dumps(dict(r,scores={'x':float('nan')}))],[]):
    try: assess(x,1)
    except ValueError: continue
    raise AssertionError(x)
row=json.dumps(dict(group='x',id='first',old='raise ValueError()',new='pass',input=[1,2]))
assert validate([row])['first']['old']=='raise ValueError()'
try: validate([row,row])
except ValueError: pass
else: raise AssertionError('duplicate')
""")


def test_impact_cpu_only_budget_on_real_rows():
    report = json.loads(run("budget.py", "backtest.jsonl", "-k", "4"))
    assert report["run"] == 120 and report["affected"] == 30
    assert report["policies"]["uniform"]["recall"] == 0.25
    for m in ("Q7", "Q3", "N2", "DS"):
        assert report["policies"][m]["hits"] == read("results.json")[m]["groups"]["AB"]["top"]["shift"]


def test_impact_transportable_prefill_reconciliation():
    assert b"overlap" in run("costs.py", "--check")
    report = read("cost-results.json")
    assert report["warm"] > 0 and 0 <= report["total"]["overlap"] <= 120
