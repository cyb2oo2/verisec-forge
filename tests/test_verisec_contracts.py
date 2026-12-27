"""Verify the frozen verdicts and deterministic report without application dependencies."""
from pathlib import Path
import subprocess
import sys


def test_verisec_contracts():
    here = Path(__file__).resolve().parents[1] / "verisec" / "contracts"
    for args in (["verify.py"], ["robust.py"], ["publish.py", "--check"]):
        subprocess.run([sys.executable, "-B", "-S", *args], cwd=here, check=True, timeout=90)
