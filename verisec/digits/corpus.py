"""Restricted AST extraction. Applies previously published parsing and Git helpers."""
from study import *
import ast
import re
import warnings
import source as earlier
from archive import git,directory,blobs
import mine

LABEL={"maxprofit":("profit","gain"),"rob":("loot",),"maxarea":("area",),
       "maxsubarray":("sum",),"maxproduct":("product",),"trap":("water",)}
mine.NAMES=set(LABEL)
MATCH=re.compile(r"(?i)(?<!\d)0*(11|42|53|121|122|152|198)(?!\d)|profit|stock|area|water|trap|subarray|rob|product|container")


def extract(raw,repo,rev,path):
    for m,plain,code in mine.extract(raw):
        f=ast.parse(code)
        if len(list(ast.walk(f)))>246 or any(isinstance(n,ast.Name) and n.id=="aux" for n in ast.walk(f)):
            continue
        m.update(repo=repo,rev=rev,file=path,shape=earlier.shape(code),
                 digits=sorted({int(n) for n in re.findall("[0-9]",code)}))
        yield sha(m)[:15],dict(meta=m,plain=plain,code=code)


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
    order=sorted(names,key=lambda path:(not MATCH.search(path),path))[:1600]
    hits={}
    for key,raw in blobs(d,r,[rev+":"+path for path in order]).items():
        if not any(t in raw.lower().replace(b"_",b"") for t in (b"max",b"rob",b"trap")):
            continue
        hits.update(extract(raw,r,rev,key[41:]))
    return hits


if __name__=="__main__":
    from concurrent.futures import ThreadPoolExecutor
    warnings.simplefilter("ignore",SyntaxWarning)
    d=Path(sys.argv[1]).resolve()
    tips=read(d/"tips.json")
    require(set(tips)==set(frame(len(tips))),"frame")
    with ThreadPoolExecutor(5) as pool:
        hits=pool.map(lambda r:scan(d,r,tips[r]),sorted(tips))
        data={k:v for result in hits for k,v in result.items()}
    save(d/"pool.json",data)
    print(len(data),len({u["meta"]["repo"] for u in data.values()}),Counter(u["meta"]["fn"]for u in data.values()))
