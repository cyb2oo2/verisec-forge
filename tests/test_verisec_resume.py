"""Offline regression and falsification checks for the reachable-state study."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys

BASE = Path(__file__).resolve().parents[1] / "verisec" / "resume"


def run(*args):
    return subprocess.run([sys.executable, "-B", "-S", *args], cwd=BASE,
                          stdout=subprocess.PIPE, check=True).stdout


def read(name):
    return json.loads((BASE / name).read_bytes())


def test_resume_locked_study_and_clusters():
    assert b"65,536" in run("verify.py")


def test_resume_generated_report_and_cases():
    assert b"64 interactive" in run("publish.py", "--check")
    text = (BASE / "explore.html").read_text(encoding="utf8")
    decoded = json.loads(text.split("const data=", 1)[1].splitlines()[0])
    visible = {b["id"]: b for b in decoded["blocks"]}
    assert len(visible) == 64
    gold = read("questions.json")
    for model in ("Q7", "Q1", "DS"):
        source = read("raw/" + model + ".json")["answers"]
        for k, row in gold.items():
            if row["task"] != "code":
                continue
            t = visible[row["block"]]
            key = ",".join(map(str, row["cell"]))
            assert t["answers"][model + "/open"][key][1] == source[k][0]


def test_resume_disjoint_owners_and_one_digit_changes():
    panel = read("panel.json")
    questions = read("questions.json")
    owners = set()
    inputs = set()
    for r in panel["selected"]:
        owner = panel["roster"][r["unit"]]["repo"].split("/")[0].lower()
        assert owner not in owners
        owners.add(owner)
        for b in r["blocks"]:
            assert b["tails"][0] == b["tails"][1][::-1]
            for tail in b["tails"]:
                for p in b["prefixes"]:
                    key = tuple(p + tail)
                    assert key not in inputs
                    inputs.add(key)
            assert len(set(b["truth"][0])) == 2 and len(set(b["truth"][1])) == 1
            assert set(b["states"]).isdisjoint(sum(b["truth"], []))
    assert len(inputs) == 256 and len(owners) == 32
    for m in ("Q7", "Q1", "DS"):
        lengths = defaultdict(list)
        token_ids = read("tokens/" + m + ".json")["prompts"]
        for k, r in questions.items():
            if r["task"] != "code":
                continue
            t, arm, i, j = r["cell"]
            if arm in ("live", "dead", "guard"):
                lengths[r["block"], t, i].append(token_ids[k][0])
        assert len(lengths) == 256
        assert all(len(v) == 6 and len(set(v)) == 1 for v in lengths.values())


def test_resume_oracle_and_shortcuts():
    run("-c", """
from score import *
q=read('questions.json')
p=read('panel.json')
gold={k:v['answer'] for k,v in q.items()}
result=grade(gold,p,q)
assert result['replicated'] and result['gate']
for g in 'AB':
    z=result['groups'][g]
    assert z['contrast']==64 and z['tail']==2/65536
    a=z['arms']
    assert a['live']['all4']==64 and a['copy']['all4']==a['ignore']['all4']==a['shift']['all4']==0
    assert a['ignore']['active']['hits']+a['ignore']['quiet']['hits']==192
for fixed in (None, 4):
    answers={k:fixed if v['task']=='code' else gold[k] for k,v in q.items()}
    alternate=grade(answers,p,q)
    assert not alternate['replicated'] and alternate['groups']['AB']['contrast']==0
assert parse('-2.')==-2 and parse('2 or 3') is None
assert reference([0,0,0,0])==1 and reference([1,1,1,1])==2/16
""")


def test_resume_portable_grade(tmp_path):
    raw = read("raw/Q7.json")["answers"]
    answers = tmp_path / "answers.jsonl"
    answers.write_bytes(b"".join(json.dumps({"id": k, "text": raw[k][0]}).encode() + b"\n"
                               for k in reversed(raw)))
    assert json.loads(run("audit.py", "grade", str(answers), "--json")) == read("results.json")["Q7"]["open"]
    run("-c", """
from audit import load
a=b'{"id":"a","text":"3"}'
for rows in ([a,a],[],[b'{"id":"b","text":""}']):
    try:
        load(rows,{"a":0})
    except ValueError:
        continue
    raise AssertionError("accepted malformed packet")
""")


def test_resume_switches_from_raw_answers():
    q = read("questions.json")
    raw = read("raw/Q7.json")["answers"]
    counts = Counter()
    cases = defaultdict(dict)
    for k, r in q.items():
        if r["task"] == "code":
            t, a, i, j = r["cell"]
            if a == "live":
                cases[r["block"], i][t, j] = (int(raw[k][0].strip().rstrip(".")), r["answer"])
    for key, row in cases.items():
        for t in range(2):
            counts[t] += row[t, 0][0] != row[t, 1][0]
        counts["all"] += all(actual == pred for pred, actual in row.values())
    assert (len(cases), counts[0], counts[1], counts["all"]) == (128, 28, 34, 1)


def test_resume_exploratory_decoding_pairs():
    q = read("questions.json")
    for model in ("Q7", "Q1"):
        data = read("paired/" + model + ".json")
        old = read("raw/" + model + ".json")["answers"]
        rows = data["tasks"]["resume"]["records"]
        assert set(rows) == set(old)
        recovered = lost = changed = 0
        for k, d in rows.items():
            assert d["1.1"][0] == old[k][0]
            assert d["1.0"][2] == d["logits"]
            if q[k]["task"] != "code":
                continue
            a = int(d["1.1"][0].strip().rstrip("."))
            b = int(d["1.0"][0].strip().rstrip("."))
            y = q[k]["answer"]
            recovered += a != y == b
            lost += a == y != b
            changed += a != b
        expected = (326, 195, 869) if model == "Q7" else (176, 270, 1369)
        assert (recovered, lost, changed) == expected
