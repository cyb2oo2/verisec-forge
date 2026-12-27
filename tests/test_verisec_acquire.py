"""Public replay and failure behavior of the small, dependency-free checker."""
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parents[1] / "verisec" / "acquire"


def test_acquisition_replay():
    for args in (["verify.py"], ["publish.py", "--check"]):
        subprocess.run([sys.executable, "-B", "-S", *args], cwd=HERE, check=True, timeout=90)


def test_evidence_receipt():
    example = json.loads((HERE / "example.json").read_bytes())

    def run(v):
        return subprocess.run([sys.executable, "-B", "-S", "receipt.py"],
                              cwd=HERE, input=json.dumps(v).encode(), capture_output=True, timeout=15)

    def verdict(record):
        process = run(record)
        assert process.returncode == 0, process.stderr
        return json.loads(process.stdout)

    assert verdict(example)["decision"] == "fail"
    assert verdict(dict(example, register=None))["reason"] == "unknown_register"
    assert verdict(dict(example, claims=[]))["missing"] == ["brief"]
    example["register"]["active"] = ["formal"]
    assert verdict(example)["decision"] == "pass"
    example["register"]["active"] = ["formal", "brief"]
    assert verdict(example)["reason"] == "conflict"
    example["register"]["active"] = []
    assert verdict(example)["reason"] == "no_applicable_requirement"
    assert run(dict(example, claims=example["claims"] * 2)).returncode != 0
    example["claims"][0]["case"] = "another-case"
    assert run(example).returncode != 0
