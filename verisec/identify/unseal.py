"""Recreate JSON field order from the locked replay. Verify the original pre-inference digest."""
from replay import replay,untimed
from common import ROOT,read,check,sha,require
import sys
import json
from pathlib import Path


def order(data,reference):
    if isinstance(data,dict):
        require(data.keys()==reference.keys(),"schema")
        return {k:order(data[k],v) for k,v in reference.items()}
    if isinstance(data,list):
        return [order(x,v) for x,v in zip(data,reference,strict=True)]
    return data


if __name__=="__main__":
    cache=Path(sys.argv[1])
    check("blind.lock.json")
    # The private cache used sorted JSON but the committed digest used original insertion order.
    # Obtain only the ordering from replay. No measurements are replaced.
    sealed=json.loads((cache/"sealed-execution.json").read_bytes())
    fresh=replay(cache)
    require(sha(untimed(sealed))==sha(untimed(fresh)),"drift")
    data=order(sealed,fresh)
    b=json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False).encode()+b"\n"
    require(sha(b)==read("execution.lock.json")["files"]["executions.json"],"sealed digest")
    (ROOT/"executions.json").write_bytes(b)
    print(check("execution.lock.json"))
