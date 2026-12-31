"""Verify locked records, coupled assignments, external grading and display fidelity."""
import json
import math
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "verisec" / "digits"
ARMS = ("off", "full", "generated")


def run(*args):
    return subprocess.run([sys.executable, "-B", "-S", *args], cwd=ROOT,
                          check=True, stdout=subprocess.PIPE).stdout


def read(f):
    return json.loads((ROOT / f).read_bytes())


def test_digits_seals_and_independent_calculation():
    assert b"65,536" in run("verify.py")


def test_digits_synthetic_controls():
    run("-c", """
from score import *
q,p=read('questions.json'),read('panel.json')
truth={k:t['answer'] for k,t in q.items()}
penalty=dict(truth)
invalid=dict(truth)
for k,t in q.items():
    if t['task']=='cross' and t['mask'][t['side']]=='1':
        penalty[k]=t['foil']
        invalid[k]=None
def test(full):
    return analysis(dict(off=truth,full=full,generated=truth),q,p)
assert not test(truth)['passes_both']
assert not test(invalid)['passes_both']
z=test(penalty)
assert z['passes_both']
for g in 'AB':
    r=z['groups'][g]
    off=r['arms']['off']
    assert off['semantic']['both']==512 and off['plain']['both']==64
    assert off['target']['flip']==off['positions']['flip']==0
    h=r['arms']['full']
    assert h['total']['target']==-512 and h['total']['foil']==0
    assert h['target']['lost']==512 and h['target']['gained']==0
    assert h['semantic']['reverse']==h['semantic']['both']==128
    assert r['effects']['full']['tail']==2/65536
    assert r['effects']['generated']['count']==0
assert all(parse(x) is None for x in ['I choose 4','1.0','x','1 2','','1234567'])
assert parse(' +04. ')==4
""")


def test_digits_external_reader_rejects_incomplete_or_duplicate():
    run("-c", """
from audit import load
import json
q={'x':{},'y':{}}
x,y=[json.dumps(dict(id=k,text='2')) for k in q]
assert load([x,y],q)==dict(x=2,y=2)
for bad in ([x],[x,y,x],[x,x],[y,'{}'],[x,y,x.replace('x','z')]):
    try:
        load(bad,q)
    except ValueError:
        continue
    raise AssertionError(bad)
""")


def test_digits_grade_published_free_text(tmp_path):
    raw = read("raw/Q7.json")["answers"]
    args = ["audit.py", "grade", "--json"]
    for a in ARMS:
        path = tmp_path / (a + ".jsonl")
        path.write_text("".join(json.dumps(dict(id=k, text=r[a][0])) + "\n"
                                for k, r in raw.items()), encoding="utf-8")
        args.extend(["--" + a, path])
    assert json.loads(run(*args)) == read("results.json")["Q7"]["free"]


def test_digits_viewer_no_missing_cells_or_substituted_answers():
    assert b"explore.html" in run("publish.py", "--check")
    html = (ROOT / "explore.html").read_text(encoding="utf8")
    data = json.loads(html.split('id="data">', 1)[1].split("</script>", 1)[0])
    q = read("questions.json")
    assert len(data["cases"]) == 128
    for m in ("Q7", "Q1", "DS"):
        raw = read(f"raw/{m}.json")["answers"]
        keys = set()
        for case in data["cases"]:
            assert len(case["rows"]) == 18
            for code, r in case["rows"].items():
                key = r["key"]
                keys.add(key)
                t = q[key]
                assert code == str(t["side"]) + t["mask"] + str(t["order"])
                assert case["id"] == t["block"]
                assert case["answers"][t["side"]] == t["answer"]
                slots = r["slots"] or []
                for role in ("answer", "foil"):
                    j = t["side"] if role == "answer" else 1 - t["side"]
                    assert (t[role] in slots) == (t["mask"] != "base" and t["mask"][j] == "1")
                for a, v in zip(ARMS, r[m], strict=True):
                    text, _, scores, normalizer = raw[key][a]
                    assert v[0] == text
                    for j, role in enumerate(("answer", "foil"), start=2):
                        assert abs(v[j] - math.exp(scores[t[role]] - normalizer)) < 1e-8
        assert keys == {k for k, r in q.items() if r["task"] in ("base", "cross")}


def test_digits_localization_formula_and_display():
    run("-c", """
from scope import marked
assert marked('def evaluate(items):\\n    aux = (5, 9)\\n    return 2',[15,19,12],list(range(10,20)))==[15,19]
assert not marked('return 5',[15],list(range(10,20)))
""")
    original = read("raw/Q7.json")["answers"]
    extra = read("raw/scope.json")["answers"]
    html = (ROOT / "explore.html").read_text(encoding="utf8")
    data = json.loads(html.split('id="data">', 1)[1].split("</script>", 1)[0])
    for case in data["cases"]:
        for row in case["rows"].values():
            key = row["key"]
            for j, which in enumerate(("slots", "rest")):
                assert row["extra"][j][0] == extra[key][which][0]
                for digit in range(10):
                    expected = original[key]["raw"][0][digit] + original[key]["full"][2][digit]
                    assert extra[key]["slots"][2][digit] + extra[key]["rest"][2][digit] == expected
