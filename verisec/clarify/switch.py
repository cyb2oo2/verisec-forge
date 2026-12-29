"""Two alternative author replies. A separate diagnostic with the same frozen engine."""
import sys
from pathlib import Path
from utils import sha,read,require,check
from feedback import challenge
from prompts import aggregate


def analyze(data,log):
    items,tasks=challenge(data)
    stage=log["stages"]["first"]
    require(log["model"]=="Q7" and sha(tasks)==stage["prompts"],"branch prompts")
    for k,c in items.items():
        for i,arm in enumerate(c["arms"]):
            ranks=aggregate(stage["records"][k+"/"+str(i)]["scores"])
            arm["choice"]=c["rest"][ranks[0]]
            arm["hit"]=arm["choice"] in arm["best"]
    return items


if __name__=="__main__":
    import tiled
    check("branch")
    def jobs(d,m,stage,h):
        return challenge(d)[1] if stage=="first" else {}
    # These are alternative replies to the same first question. There is no
    # second inference stage. Derive choices from the logged scores in analyze.
    tiled.jobs=jobs
    tiled.update=lambda *args:None
    tiled.run("Q7",Path(sys.argv[1]),Path(sys.argv[2]),False)
