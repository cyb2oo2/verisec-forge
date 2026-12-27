"""Deterministic JSON I/O. None of the generation code needs a checkout of a target."""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
def digest(x):
    return sha256(x if isinstance(x, bytes) else raw(x)).hexdigest()
def read(path):
    return json.loads((ROOT / path).read_bytes())
def write(path, obj):
    p = ROOT / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes((json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False)+"\n").encode())

def check(lock):
    frozen = read(lock)
    for p,h in frozen["files"].items():
        if digest((ROOT/p).read_bytes()) != h:
            raise ValueError(f"Lock mismatch: {p}")
    return digest(frozen)
