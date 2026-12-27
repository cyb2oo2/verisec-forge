"""Stable file names and integrity checks for the acquisition experiment."""
from hashlib import sha256
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def encode(v):
    return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(v):
    if isinstance(v,str):
        v=v.encode()
    return sha256(v if isinstance(v,bytes) else encode(v)).hexdigest()
def read(name):
    return json.loads((ROOT/name).read_bytes())
def save(name,v,compact=False):
    p=ROOT/name
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes((encode(v) if compact else json.dumps(v,ensure_ascii=False,indent=2,allow_nan=False).encode())+b"\n")
def require(ok,why):
    if not ok:
        raise ValueError(why)
def check(name):
    record=read(name)
    for n,h in record["files"].items():
        require(sha((ROOT/n).read_bytes())==h,"content drift: "+n)
    return sha(record)
