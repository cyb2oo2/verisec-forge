"""Post-hoc color identity control on the separate evidence questions."""
import argparse
from pathlib import Path
from common import ROOT,read,check
from tasks import corpus

def renamed(cache=None):
    tasks=corpus({k:"unused" for k in read("projects.json")})
    return {k:(q.replace("Blue","__tmp__").replace("Gold","Blue").replace("__tmp__","Gold"),o)
            for k,(q,o) in tasks.items() if k.endswith("/obs") or "/scope/" in k}

if __name__=="__main__":
    import infer
    p=argparse.ArgumentParser()
    p.add_argument("model",choices=read("../models.json"))
    p.add_argument("--out",type=Path,default=Path("rerun-names"))
    args=p.parse_args()
    infer.render=renamed
    infer.check=lambda _:check("names.lock.json")
    infer.run(args.model,None,ROOT/args.out/(args.model+".json"),False)
