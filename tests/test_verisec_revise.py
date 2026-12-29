"""Exercise parent-only public entry points, score replay and counterfactual safeguards."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parents[1] / "verisec" / "revise"


def run(*args):
    return subprocess.check_output([sys.executable, "-B", "-S", *args], cwd=HERE, timeout=90)


def test_frozen_results_and_artifacts():
    report = run("verify.py")
    assert b"3037 model records" in report
    run("report.py", "--check")
    run("publish.py", "--check")


def test_existing_checks_can_refute_but_cannot_certify():
    old = json.loads(run("check_rule.py", "--case", "Ordinal"))
    assert old["decision"] == "survives" and "changed" not in old
    later = json.loads(run("check_rule.py", "--case", "Ordinal", "--history"))
    assert later["parent"] == old["parent"]
    assert later["changed"]["wrong"] == 7
    plural = json.loads(run("check_rule.py", "--case", "Pluralize", "--history"))
    assert plural["decision"] == "reject" and plural["parent"]["wrong"] == 101
    assert plural["changed"]["passed"] == 1


def test_custom_checker_and_bounded_language(tmp_path):
    sample = tmp_path / "checks.json"
    sample.write_text(json.dumps([{"x": [" abc "], "y": "ABC"}, {"x": ["z"], "y": "Z"}]))
    base = ["check_rule.py", "--file", str(sample), "--expr"]
    assert json.loads(run(*base, "x.strip().upper()"))["decision"] == "survives"
    for expression in ("?", "x.lower()", "x.__class__", "x.zfill(1000000000)", "open(x)"):
        assert json.loads(run(*base, expression))["decision"] == "reject"


def test_owner_split_and_measurement():
    meta = json.loads((HERE / "cases.json").read_bytes())
    labels = {p["repo"].split("/")[0]: p["group"] for p in meta.values()}
    assert len(labels) == len(meta) == 9
    assert list(labels.values()).count("confirm") == 4
    assert all(v["role"] == "repair" for v in meta.values() if v["group"] == "confirm")
    results = json.loads((HERE / "results.json").read_bytes())
    q = results["Q7"]
    assert q["calibration"]["arms"]["words"]["gate"]
    assert not q["calibration"]["arms"]["balanced"]["gate"]
    assert q["groups"]["repairs"]["judge"]["arms"]["words"]["paired"] == 0
    assert q["groups"]["repairs"]["programs"]["arms"]["seed"]["complete"] == 0
    assert q["stress"]["groups"]["repairs"]["words"]["joint"] == 1
