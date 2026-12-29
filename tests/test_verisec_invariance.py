"""Offline checks for the segmentation and body exchange study."""
from pathlib import Path
import json
import subprocess
import sys

STUDY = Path(__file__).resolve().parents[1] / "verisec" / "invariance"


def run(*args):
    return subprocess.check_output(
        [sys.executable, "-B", "-S", *args], cwd=STUDY, encoding="utf-8", timeout=90
    )


def test_invariance_commitments_and_tables():
    assert "identity controls" in run("verify.py")
    assert "Verified" in run("publish.py", "--check")


def test_invariance_body_transfer_counts_abstentions():
    run("-c", """
from score import *
qs, truth = questions()
real = [q for q in qs if q['task']=='go']
ok = swapping(real,truth,truth)
assert ok['matched']==96 and ok['swapped']==0 and ok['correct_pairs']==48
assert ok['permutations']==4096 and ok['tail']==2/4096
wrong = {k:{'Y':'N','N':'Y','?':'?'}[v] for k,v in truth.items()}
assert swapping(real,truth,wrong)['reversed_pairs']==48
no = {k:'?' for k in truth}
m = summary(real,truth,no)
assert m['complete']==0 and m['correct']==48 and m['decided']==0
assert swapping(real,truth,no)['tail']==1.0
assert parse_free('37/?')=='?' and parse_free('37/Y extra')=='!'
""")


def test_invariance_token_path_and_free_syntax():
    with (STUDY / "catalog.json").open(encoding="utf-8") as stream:
        key = json.load(stream)["keys"][0]
    for m, sep, same in (("Q7", "slash", False), ("DS", "slash", True), ("DS", "space", False),
                         ("Q7", "hash", True)):
        z = json.loads(run("inspect_readout.py", "--id", key, "--model", m, "--sep", sep))
        assert all((q["native"] == q["split"]) == same for q in z["candidates"])
        assert abs(sum(z["native"]["probability"].values()) - 1.0) < 1e-10
        if same:
            assert z["split"] == z["native"]


def test_invariance_evidence_and_ties():
    run("-c", """
from score import *
from math import isclose
alphabet={'codes':{'Y':3,'N':2,'?':1}, 'joined':{'slash':{'Y':[6],'N':[5],'?':[4]}}}
c,t,p=choice([-0.7,[-1,-1,-1],[-2,-1,-3]],alphabet,0,'slash',False)
assert c=='?' and t and all(isclose(a,1/3) for a in p)
c,t,p=choice([-0.7,[-1,-1,-1],[-2,-1,-3]],alphabet,0,'slash',True)
assert c=='N' and not t
assert not valid_answers([True]*len(PANEL))
assert estimate([0,1,1,2],1,False)==1
assert estimate([0,1,1,2],1,True)==2
""")
