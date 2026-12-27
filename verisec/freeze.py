"""Append-only stages. Run from a fresh copy if preparing a different experiment."""
import secrets
import sys
from datetime import datetime, timezone
from core import ROOT,check,digest,read,write

def seal(name,files,**meta):
    path=ROOT/(name+".lock.json")
    if path.exists():
        raise FileExistsError(path)
    write(path,dict(utc=datetime.now(timezone.utc).isoformat(),
        files={f:digest((ROOT/f).read_bytes()) for f in files},**meta))

if __name__=="__main__":
    if sys.argv[1]=="protocol":
        seal("protocol",["PROTOCOL.md","design.py","core.py","generate.py","expressions.py",
            "policies.py","models.json","origins.json","excluded.json","freeze.py"])
    elif sys.argv[1]=="decisions":
        parent=check("protocol.lock.json")
        files=["raw/"+k+".json" for k in read("models.json")]
        for f in files:
            log=read(f)
            assert log["protocol"]==parent and len(log["rows"])==30
        seal("decisions",["protocol.lock.json",*files],seed=secrets.randbits(64))
