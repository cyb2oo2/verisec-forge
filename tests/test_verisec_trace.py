"""Portable checks for the crossed Python call panel. No upstream or accelerator access."""
from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys


WHERE = Path(__file__).resolve().parents[1] / "verisec" / "trace"


def run(*args):
    return subprocess.run([sys.executable, "-B", "-S", *args], cwd=WHERE, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout


def artifact(name):
    return json.loads((WHERE / name).read_bytes())


def test_trace_locked_inputs_and_scores():
    assert b"240 calls" in run("verify.py")


def test_trace_rendered_evidence():
    assert b"96 call records" in run("publish.py", "--check")
    assert b"contradictions" in run("single.py", "--check")
    html = (WHERE / "explore.html").read_text(encoding="utf8")
    payload = json.loads(html.split("const data=", 1)[1].splitlines()[0])
    cases = artifact("catalog.json")["cases"]
    targets = {k: v for k, v in cases.items() if v["split"] == "test"}
    displayed = {x["id"]: x for b in payload["blocks"] for x in b["cells"]}
    assert displayed.keys() == targets.keys()
    for model in payload["stats"]:
        raw = artifact("raw/" + model + ".json")["free"]
        for k, row in targets.items():
            assert displayed[k]["states"] == row["states"]
            for lane, uid in row["ids"].items():
                assert displayed[k][model]["raw"][lane] == raw[uid][0]


def test_trace_no_single_axis_solution():
    cases = list(artifact("catalog.json")["cases"].values())
    for attribute in ("unit", "index"):
        axes = defaultdict(list)
        for c in cases:
            axes[c["block"], c[attribute]].append(c["answer"])
        assert len(axes) == 120
        assert all(sorted(y) == [0, 1] for y in axes.values())
    for attr in ("pair", "unit", "index", "family"):
        train = {c[attr] for c in cases if c["split"] == "train"}
        test = {c[attr] for c in cases if c["split"] == "test"}
        assert train.isdisjoint(test)


def test_trace_neutral_prompts_and_parser():
    run("-c", """
from tasks import build
from score import parse, readout, paired
from diagnostics import contrast
q,text=build()
for k,r in q['cases'].items():
    for name,uid in r['ids'].items():
        assert ('interpreter' in text[uid]) == (name=='given')
        assert ('Does this call return ' in text[uid]) == (name in ('verdict','given'))
        if name=='value':
            assert text[uid].endswith('What integer does this call return? Give only the integer.')
assert parse('Yes!',True)==1 and parse(' No. ',True)==0 and parse('-4.',False)==-4
assert all(parse(x,True) is None for x in ('Yes, maybe','n','Yes and No',''))
assert all(parse(x,False) is None for x in ('1.5','-','I think 4','1 2'))
log={'scores':{'x':[[-2,-1,-1],[-1,-4,-1]]}}
assert readout(log,'x','first_token')==1 and readout(log,'x','sequence')==0
z=paired([dict(block='b',pair='p',family='r',answer=i) for i in [0,1,1,0]],[0,None,0,1])
assert (z['correct'],z['swapped'],z['invalid'],z['all4'])==(1,2,1,0)
assert contrast([(1,4),(0,5),(0,7),(1,8)])==(0,False)
""")


def test_trace_raw_consistency():
    q = artifact("catalog.json")["cases"]
    free = artifact("raw/Q7.json")["free"]
    conflicts = joint = 0
    for c in q.values():
        if c["split"] != "test":
            continue
        def answer(name):
            return free[c["ids"][name]][0].strip().rstrip(".!").lower()
        assert answer("verdict") in {"yes", "no"}
        predicted = answer("verdict") == "yes"
        n = int(answer("value"))
        conflicts += predicted != (n == c["claim"])
        joint += predicted == c["answer"] and n == c["result"]
    assert (conflicts, joint) == (67, 11)
    assert artifact("single/summary.json")["contradictions"] == conflicts


def test_trace_portable_evaluator(tmp_path):
    q = artifact("catalog.json")
    primary = [k for k, v in q["entries"].items() if v["group"] != "train" and v["task"] != "given"]
    control = [k for k, v in q["entries"].items() if v["task"] == "given"]
    assert (len(primary), len(control)) == (552, 96)
    for model, z in artifact("results.json").items():
        raw = artifact("raw/" + model + ".json")["free"]
        for name, keys in (("primary", primary), ("control", control)):
            (tmp_path / name).write_bytes(b"".join(
                json.dumps({"id": k, "text": raw[k][0]}).encode() + b"\n" for k in reversed(keys)))
        result = json.loads(run("audit_answers.py", "score", str(tmp_path / "primary"),
                                "--oracle", str(tmp_path / "control")))
        assert result["verdict"] == z["paired"]["free"]
        assert result["given_return_control"] == z["paired"]["given_free"]
        assert result["numeric_gate"] == z["paired"]["numeric_gate"]
        assert result["returns"] == z["values"]["value"]
        assert result["states"] == z["timeline"]
        assert result["transitions"] == z["gaps"]["numeric_gate"]
        assert result["calibration"] == {k: z["gates"][k] for k in ("word", "number")}
    run("-c", """
from audit_answers import load, Path
import sys
try:
    load(Path(sys.argv[1]), [])
except ValueError:
    pass
else:
    raise AssertionError("unexpected IDs accepted")
""", str(tmp_path / "control"))
