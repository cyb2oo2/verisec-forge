"""Mine simple forward reductions without executing repository modules."""
import ast
import re
import warnings
from base import *
import mine
from archive import blobs, directory, git

FNS={"maxprofit":"profit","rob":"loot","mincostclimbingstairs":"steps",
     "maxsubarray":"sum","maxproduct":"product","maxscoresightseeingpair":"sight",
     "maxascendingsum":"ascend","findlengthoflcis":"run","wigglemaxlength":"wiggle",
     "maxturbulencesize":"turbulence"}
mine.NAMES=set(FNS)
mine.MATCH=re.compile(r"(?i)(?<!\d)0*(53|121|152|198|376|674|746|978|1014|1800)(?!\d)|profit|stock|ascend|increas|turbulen|subarray|climb|robb|wiggle|product|stair|sightseeing")


def shape(code):
    f=ast.parse(code)
    ren={}
    for n in ast.walk(f):
        if isinstance(n,ast.Name) and n.id not in mine.BUILT|{"items"}:
            n.id=ren.setdefault(n.id,"v"+str(len(ren)))
    return sha(ast.dump(f))


def loop_info(code):
    """Restrict remaining reads to the current or previous item and lengths."""
    f=ast.parse(code).body[0]
    if not isinstance(f.body[-2],ast.For):
        return
    loop=f.body[-2]
    if not isinstance(loop.target,ast.Name) or loop.orelse:
        return
    name=loop.target.id
    if name=="items" or name in mine.BUILT:
        return
    if any(isinstance(n,(ast.List,ast.While,ast.For)) and n is not loop for n in ast.walk(f)):
        return
    if any(isinstance(n,ast.Subscript) and isinstance(n.ctx,ast.Store) or
           isinstance(n,ast.Name) and n.id=="items" and isinstance(n.ctx,ast.Store) for n in ast.walk(f)):
        return
    if any(isinstance(n,ast.Name) and n.id==name and isinstance(n.ctx,ast.Store) for s in loop.body for n in ast.walk(s)):
        return
    kind=ast.unparse(loop.iter)
    options={}
    for i in range(3):
        options[f"items[{i}:]" if i else "items"]=("value",i)
        options[f"range({i}, len(items))" if i else "range(len(items))"]=("index",i)
        options[f"range({i}, len(items))"]=("index",i)
    if kind not in options:
        return
    mode,start=options[kind]
    reads=False
    for s in loop.body+[f.body[-1]]:
        for node in ast.walk(s):
            for child in ast.iter_child_nodes(node):
                if not (isinstance(child,ast.Name) and child.id=="items"):
                    continue
                text=ast.unparse(node)
                if text=="len(items)":
                    continue
                if mode!="index" or text not in (f"items[{name}]",f"items[{name} - 1]"):
                    return
                reads|=text.endswith(" - 1]")
    return dict(mode=mode,start=start,previous=reads,target=name)


def extract(raw,repo,rev,path):
    for meta,plain,code in mine.extract(raw):
        info=loop_info(code)
        if not info:
            continue
        family=FNS[meta["fn"].replace("_","").lower()]
        meta.update(repo=repo,rev=rev,file=path,family=family,shape=shape(code),loop=info)
        yield sha(meta)[:15],dict(meta=meta,plain=plain,code=code)


def scan(dst,repo,rev):
    if not rev:
        return {}
    info=git("-C",directory(dst,repo),"-c","core.quotepath=false","ls-tree","-lr",rev).decode("utf8","replace")
    names=[]
    for row in info.splitlines():
        if "\t" not in row:
            continue
        parts,path=row.split("\t",1)
        size=parts.split()[-1]
        if (path.endswith(".py") and size.isdigit() and int(size)<46000 and '"' not in path
            and not mine.SKIP.search(path)):
            names.append(path)
    order=sorted(names,key=lambda path:(not mine.MATCH.search(path),path))[:1600]
    hits={}
    for key,raw in blobs(dst,repo,[rev+":"+path for path in order]).items():
        if not any(t in raw.lower().replace(b"_",b"") for t in (b"max",b"rob",b"length",b"climb",b"wiggle")):
            continue
        hits.update(extract(raw,repo,rev,key[41:]))
    return hits


if __name__=="__main__":
    from concurrent.futures import ThreadPoolExecutor
    from collections import Counter
    warnings.simplefilter("ignore",SyntaxWarning)
    dst=Path(sys.argv[1]).resolve()
    tips=read(dst/"tips.json")
    require(set(tips)==set(frame()),"coverage")
    with ThreadPoolExecutor(5) as pool:
        hits=pool.map(lambda r:scan(dst,r,tips[r]),sorted(tips))
        data={k:v for result in hits for k,v in result.items()}
    save(dst/"pool.json",data)
    print(len(data),len({row["meta"]["repo"] for row in data.values()}),Counter(v["meta"]["family"] for v in data.values()))
