"""Recruitment only. Read bare Git objects, never build or import repository packages."""
import re
from concurrent.futures import ThreadPoolExecutor
from common import *
sys.path.insert(0, str(SEEK))
from archive import get
from utils import forbidden, norm


def sources(name="sources.txt"):
    old = read("../seek/screen.json")
    taken = set(map(owner, [*old["primary"], *old["extra"]]))
    aliases = forbidden()
    for r in (ROOT/name).read_text().split():
        require(re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", r), "source")
        if norm(r) not in aliases and owner(r) not in taken:
            yield r


if __name__ == "__main__":
    d = Path(sys.argv[1])
    (d/"git").mkdir(exist_ok=True, parents=True)
    extra = "--extra" in sys.argv
    roster = list(sources("supplement.txt" if extra else "sources.txt"))
    with ThreadPoolExecutor(7) as pool:
        tips = dict(zip(roster, pool.map(lambda r: get(d, r, depth=1), roster)))
    save(d.resolve()/("extra.json" if extra else "tips.json"), tips)
    print(len(tips), "repositories requested,", sum(bool(t) for t in tips.values()), "obtained")
