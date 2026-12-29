"""Recompute the published study and test the planner through its CLI."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parents[1] / "verisec" / "clarify"


def run(*args):
    return subprocess.check_output(
        [sys.executable, "-B", "-S", *args], cwd=HERE, timeout=120
    )


def test_clarification_study():
    run("verify.py")
    run("audit.py")
    run("publish.py", "--check")


def test_information_and_absent_hypothesis():
    initial = json.loads(run("ask.py", "--file", "example.json"))
    assert initial["next"] == "larger-positive-boundary"
    assert [a["bits"] for a in initial["ranking"]] == [1, 0]
    base = ["ask.py", "--example", "short-number"]
    a = json.loads(run(*base, "--mode", "closed", "--asked", "6"))
    assert (a["status"], a["prediction"]) == ("conditional", "1M")
    b = json.loads(run(*base, "--mode", "old", "--asked", "6"))
    assert b["status"] == "refuted"
    assert "prediction" not in b


def test_cannot_buy_target():
    p = subprocess.run(
        [sys.executable, "-B", "-S", "ask.py", "--example", "short-number", "--asked", "1"],
        cwd=HERE,
        capture_output=True,
        timeout=12,
    )
    assert p.returncode != 0 and b"invalid questions" in p.stderr


def test_null_is_not_missing(tmp_path):
    spec = tmp_path / "options.json"
    for cell, status in [({"value": None}, "conditional"), ({}, "ambiguous")]:
        spec.write_text(json.dumps(dict(questions=[], rows=[[cell]])), encoding="utf-8")
        answer = json.loads(run("ask.py", "--file", str(spec)))
        assert answer["status"] == status
        assert ("prediction" in answer) == (status == "conditional")
