"""Local proof checker for a closed, trusted register of exact point requirements.

Only take already validated evidence as input. No code execution, retrieval or LLM.
Read a JSON record from stdin or a file and return a machine-readable receipt.
"""
import argparse
import json
import math
import sys
from pathlib import Path


def need(ok, message):
    if not ok:
        raise ValueError(message)


def scalar_id(value):
    need(type(value) in (str, bool, int, float) and
         (not isinstance(value, float) or math.isfinite(value)), "expected a finite scalar")
    return type(value).__name__, value


def nonempty(s):
    return isinstance(s, str) and bool(s.strip())


def decide(record):
    """Unknown register, explicitly empty register and incompatible rules are distinct."""
    need(isinstance(record, dict) and set(record) == {"case", "actual", "register", "claims"}, "record fields")
    key, actual = record["case"], scalar_id(record["actual"])
    need(nonempty(key), "provide the immutable case identifier")
    reg, claims = record["register"], record["claims"]
    need(isinstance(claims, list), "claims must be a list")
    by_name = {}
    for c in claims:
        need(isinstance(c, dict) and set(c) == {"case", "profile", "expected", "ref"}, "claim fields")
        need(c["case"] == key, "cross-case claim")
        need(nonempty(c["profile"]) and nonempty(c["ref"]), "missing name or source")
        need(c["profile"] not in by_name, "duplicate profile")
        scalar_id(c["expected"])
        by_name[c["profile"]] = c

    def emit(reason, refs, missing, decision="defer"):
        return dict(case=key, decision=decision, reason=reason, used=refs, missing=missing)

    if reg is None:
        return emit("unknown_register", [], ["register"])
    need(isinstance(reg, dict) and set(reg) == {"case", "active", "ref"}, "register fields")
    need(reg["case"] == key and nonempty(reg["ref"]), "register mismatch")
    names = reg["active"]
    need(isinstance(names, list) and all(map(nonempty, names)) and len(names) == len(set(names)),
         "expected unique profile names")
    refs = [reg["ref"]]
    if not names:
        return emit("no_applicable_requirement", refs, [])
    missing = []
    values = set()
    for name in names:
        if name not in by_name:
            missing.append(name)
        else:
            refs.append(by_name[name]["ref"])
            values.add(scalar_id(by_name[name]["expected"]))
    if len(values) > 1:
        return emit("conflict", refs, [])
    if missing:
        return emit("unread_requirement", refs, missing)
    if actual in values:
        return emit("exact_match", refs, [], "pass")
    return emit("exact_mismatch", refs, [], "fail")


def unique(items):
    need(len(items) == len(dict(items)), "duplicate JSON key")
    return dict(items)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        source = args.file.read_bytes() if args.file else sys.stdin.buffer.read()
        print(json.dumps(decide(json.loads(source, object_pairs_hook=unique)), indent=2))
    except (ValueError, KeyError, OSError, TypeError) as e:
        parser.error(str(e))
