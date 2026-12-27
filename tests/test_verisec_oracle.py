"""Exercise the verisec artifact in an isolated Python interpreter without installed packages."""
from pathlib import Path
import subprocess
import sys


def test_verisec_offline_replay():
    here = Path(__file__).resolve().parents[1] / "verisec"
    for args in (["verify.py"], ["build_report.py", "--check"]):
        subprocess.run([sys.executable, "-B", "-S", *args], cwd=here, check=True, timeout=90)
