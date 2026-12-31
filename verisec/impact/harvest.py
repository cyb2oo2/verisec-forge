"""Parse individual declarations only. Uses the previous structural safety checks."""
from cohort import *
import warnings
import ast
import re
import source
import mine
from changes import variants

LABEL={"maxprofit":("trade","trades"),"rob":("loot",),"maxarea":("area",),"maxsubarray":("sum",),
       "maxproduct":("product",),"trap":("water",),"mincostclimbingstairs":("steps",),
       "lengthoflis":("inc",),"findlengthoflcis":("run",),"wigglemaxlength":("wiggle",),
       "maxturbulencesize":("turbulence",),"totalfruit":("pairs",)}
mine.NAMES=set(LABEL)
MATCH=re.compile(r"(?i)(?<!\d)0*(11|42|53|121|122|152|198|300|376|674|746|904|978)(?!\d)|profit|fruit|stock|ascend|increas|turbulen|water|climb|robb|wiggle|container|product|trap|subsequence|stair|subarray")


def extract(raw,repo,rev,path):
    for m,plain,code in mine.extract(raw):
        m.update(repo=repo,rev=rev,file=path,shape=source.shape(code))
        yield sha(m)[:16],dict(meta=m,plain=plain,code=code)


def scan(d,r,rev):
    if not rev:
        return {}
    info=git("-C",directory(d,r),"-c","core.quotepath=false","ls-tree","-lr",rev).decode("utf8","replace")
    names=[]
    for row in info.splitlines():
        if "\t" not in row:
            continue
        parts,path=row.split("\t",1)
        size=parts.split()[-1]
        if (path.endswith(".py") and size.isdigit() and int(size)<46000 and '"' not in path
            and not mine.SKIP.search(path)):
            names.append(path)
    hits={}
    order=sorted(names,key=lambda path:(not MATCH.search(path),path))[:1600]
    for key,raw in blobs(d,r,[rev+":"+path for path in order]).items():
        if not any(t in raw.lower().replace(b"_",b"") for t in (b"max",b"rob",b"trap",b"length",b"fruit",b"climb",b"wiggle",b"find")):
            continue
        hits.update(extract(raw,r,rev,key[41:]))
    return hits


def old():
    t,r,p=read("../trace/frame.json"),read("../resume/panel.json"),read("../digits/panel.json")
    return ({t["roster"][k]["view"]for pair in t["pairs"] for k in pair["units"]}|
            {z["roster"][s["unit"]]["view"]for z in (r,p)for s in z["selected"]})


if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    d=Path(sys.argv[1]).resolve()
    tips=read(d/"tips.json")
    require(set(tips)==set(frame()),"tips")
    with ThreadPoolExecutor(5) as pool:
        groups=pool.map(lambda r:scan(d,r,tips[r]),sorted(tips))
        units={k:u for v in groups for k,u in v.items()}
    save(d/"pool.json",units)
    excluded=old()
    print(len(units),len({u["meta"]["repo"]for u in units.values()}))
    print(Counter(u["meta"]["fn"]for u in units.values()if u["meta"]["view"]not in excluded and any(variants(u["code"]))))
