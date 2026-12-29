"""Offline commitments, donor analysis and witness smoke tests for verisec/seek."""
import json
from pathlib import Path
import subprocess
import sys

STUDY = Path(__file__).resolve().parents[1] / "verisec" / "seek"


def study(*args):
    return subprocess.check_output(
        [sys.executable, "-B", "-S", *args], cwd=STUDY, timeout=90, encoding="utf-8"
    )


def test_seek_seal_and_release():
    assert "2324 records" in study("verify.py")
    assert "29 owners" in study("verify.py", "--sealed-only")
    assert "verified" in study("publish.py", "--check")


def test_seek_count_donors_independently():
    study("-c", """
from itertools import permutations
from collections import Counter
from diagnose import assignment
a=[[1,0,0],[1,1,0],[0,0,1],[0,1,0],[0,1,0]]
h=Counter(sum(a[j][i] for i,j in enumerate(p)) for p in permutations(range(5),3))
assert assignment(a)==[h[j] for j in range(4)]
""")
    with (STUDY / "diagnostics.json").open(encoding="utf-8") as f:
        rows = json.load(f)
    assert rows["Q7"]["history"]["transfer"]["by_budget"][3]["hist"] == [0, 0, 0, 742560, 0, 0]
    assert rows["Q7"]["all"]["changed"] == 688
    assert rows["DS"]["all"]["changed"] == 0


def test_seek_witness_and_budget():
    result = json.loads(study("witness.py", "--case", "jpoirier/algorithms"))
    assert result["found"] and not result["history"][0]["report"]
    assert result["history"][0]["observed"] == [0, 2, 1]
    assert result["audit_only"]["shortest_lexicographic"]["input"] == [0, 1]
    args = ("witness.py", "--case", "nimrodshn/algorithms", "--arm", "boundary")
    assert not json.loads(study(*args, "--budget", "1"))["found"]
    assert json.loads(study(*args, "--budget", "2"))["found"]
    transferred = json.loads(study("witness.py", "--case", "jpoirier/algorithms",
                                   "--donor", "linehk/go-algorithms"))
    assert transferred["found"] and "report" not in transferred["history"][0]


def test_seek_external_check(tmp_path):
    file = tmp_path / "evidence.json"
    file.write_text('{"x":[1,0,2],"observed":[1,0,0]}', encoding="utf-8")
    a = json.loads(study("witness.py", "--file", str(file)))
    assert a["violated"] == "OM"
    assert a["count_delta"] == {"0": 1, "2": -1} and a["descents"] == [[0, 1]]
    study("-c", """
from witness import evidence
for x,y in [([True,0],[0,1]),([2,1],[True,2]),([3,0],[0,3])]:
    try:
        evidence(x,y)
    except ValueError:
        continue
    raise AssertionError("bad input accepted")
""")
