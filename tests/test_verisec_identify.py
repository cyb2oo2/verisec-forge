"""Exercise the public entry points without network, node, models or site packages."""
import json
from pathlib import Path
import subprocess
import sys

STUDY = Path(__file__).resolve().parents[1] / "verisec" / "identify"


def run(*args):
    return subprocess.check_output(
        [sys.executable, "-B", "-S", *args], cwd=STUDY, timeout=90
    )


def test_identifiability_artifacts():
    run("verify.py")
    run("publish.py", "--check")


def test_rivals_require_both_parts():
    def survivors(*args):
        result = json.loads(run("witness.py", "indent-string", *args))
        return {row["implementation"] for row in result["selected_survivors"]}

    both = {"before", "after"}
    assert survivors("--tier", "tests") == both
    assert survivors("--only") == both
    assert survivors("--only", "test.js@16") == both
    assert survivors("--only", "test.js@18") == both
    assert survivors("--only", "test.js@16", "test.js@18") == {"after"}


def test_closed_theory_and_external_evidence():
    direct = json.loads(run("witness.py", "color-string"))
    extended = json.loads(run("witness.py", "color-string", "--tier", "extended"))
    assert direct["full_minimum"] is None
    assert extended["full_minimum"] == 2
    assert len(json.loads(run("witness.py", "color-convert"))["selected_survivors"]) == 2
    audit = json.loads((STUDY / "audit.json").read_bytes())
    assert audit["properties"]["color-convert"]["same_failfail"] == 1
    later = audit["hue"]["after"]
    assert later["failures"] == later["recovered"] == 35
    assert later["negative"] == 56
    assert later["remaining"] == later["introduced"] == 0
