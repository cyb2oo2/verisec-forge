"""Shared, standard-library paths and record checks."""
from pathlib import Path
from hashlib import sha256
import json
import sys

ROOT = Path(__file__).resolve().parent
SEEK = ROOT.parent / "seek"
MODELS = ("Q7", "Q1", "DS")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def sha(obj):
    if isinstance(obj, str):
        obj = obj.encode()
    return sha256(obj if isinstance(obj, bytes) else encode(obj)).hexdigest()


def save(f, obj, compact=False):
    p = ROOT / f
    p.parent.mkdir(parents=True, exist_ok=True)
    data = encode(obj) if compact else json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False).encode()
    with p.open("xb") as stream:
        stream.write(data + b"\n")


def read(f):
    return json.loads((ROOT / f).read_bytes())


def check(lock):
    files = read(lock + ".lock.json")
    for f, digest in files.items():
        require(sha((ROOT / f).read_bytes()) == digest, f + " changed")
    return sha(files)


def owner(repo):
    return repo.split("/")[0].lower()
