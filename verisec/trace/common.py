"""Standard library artifact helpers for the trace experiment."""
import json
import sys
from pathlib import Path
from hashlib import sha256

ROOT = Path(__file__).resolve().parent
MODELS = ("Q7", "Q1", "DS")
SEEK = ROOT.parent / "seek"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(v):
    if isinstance(v, str):
        v = v.encode()
    return sha256(v if isinstance(v, bytes) else encode(v)).hexdigest()


def read(f):
    return json.loads((ROOT / f).read_bytes())


def save(f, value, compact=False):
    p = ROOT / f
    p.parent.mkdir(exist_ok=True, parents=True)
    with p.open("xb") as handle:
        data = encode(value) if compact else json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False).encode()
        handle.write(data+b"\n")


def check(lock):
    doc = read(lock+".lock.json")
    for f,digest in doc.items():
        require(sha((ROOT/f).read_bytes()) == digest, f+" drift")
    return sha(doc)


def owner(r):
    return r.split("/")[0].lower()
