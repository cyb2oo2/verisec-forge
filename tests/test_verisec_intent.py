"""Dependency-free audit of the sealed intent study and its restricted grammar."""
from pathlib import Path
import subprocess
import sys


STUDY = Path(__file__).resolve().parents[1] / "verisec" / "intent"


def test_intent_replay():
    for args in (["verify.py"], ["publish.py", "--check"]):
        subprocess.run([sys.executable, "-B", "-S", *args], cwd=STUDY, check=True, timeout=90)


def test_restricted_predicates():
    checks = """
from predicate import parse, check_contract
for line in ("D | True | __import__('os')", "D | True | r.__class__", "D | r | r == 1",
             "D | True | x == 1", "D | True | open(r)", "D | True | r ** 10 == 1"):
    assert parse(line, 'D')["status"] == 'invalid', line
assert parse('T | True | r == x', 'D')["status"] == "citation"
assert parse('?', 'D')["status"] == 'abstain'
rule = parse('D | x > 0 | len(r) == x', 'D')
assert check_contract(rule, [3], 'abc') == 'pass'
assert check_contract(rule, [2], 'abc') == 'alarm'
assert check_contract(rule, [-1], 'abc') == 'outside'
assert check_contract(rule, [3], None) == 'error'
assert check_contract(parse('D | True | r == list(range(99999999))', 'D'), [2], []) == 'error'
"""
    subprocess.run([sys.executable, "-B", "-S", "-c", checks], cwd=STUDY, check=True, timeout=15)
