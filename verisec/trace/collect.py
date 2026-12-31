"""Metadata and read-only bare Git acquisition. No upstream module is imported."""
from concurrent.futures import ThreadPoolExecutor
import re
from common import *
sys.path.insert(1, str(SEEK))
from archive import get
from utils import norm, forbidden


def eligible():
    people = set()
    for doc,fields in (("seek/screen",("primary","extra")),("invariance/frame",("primary","extra")),
                       ("revise/frame",("tips",)),("revise/development",("tips",)),("clarify/frame",("tips",))):
        for field in fields:
            people.update(owner(r) for r in read("../"+doc+".json")[field])
    aliases = forbidden()
    for r in sorted((ROOT/"sources.txt").read_text().split(), key=lambda r:sha(["trace-source-1",r])):
        require(re.fullmatch(r"[\w.-]+/[\w.-]+",r),"repository")
        if owner(r) not in people and norm(r) not in aliases:
            people.add(owner(r))
            yield r


if __name__=="__main__":
    d = Path(sys.argv[1]).resolve()
    (d/"git").mkdir(exist_ok=True,parents=True)
    names = list(eligible())
    extra = "--extra" in sys.argv
    names = names[160:] if extra else names[:160]
    with ThreadPoolExecutor(8) as pool:
        tips = dict(zip(names,pool.map(lambda r:get(d,r,depth=1),names)))
    save(d/("extra.json" if extra else "tips.json"),tips)
    print(len(names),"requested,",sum(map(bool,tips.values())),"obtained",flush=True)
