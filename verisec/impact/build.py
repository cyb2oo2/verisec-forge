"""Re-execute allowed alternatives in isolation, then check tokenizer compatibility."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from cohort import *
from changes import swap,matches
from allocate import shuffled
from reader import MODELS,resources,prepare,chosen
import ast
import re
import subprocess


def anonymous(src):
    f=ast.parse(src)
    ren={}
    for n in ast.walk(f):
        if isinstance(n,ast.Name) and n.id not in {"items","max","min","abs","float","range","int","len","enumerate","sum"}:
            n.id=ren.setdefault(n.id,"val"+chr(97+len(ren)))
    return ast.unparse(f)


def formatted(text,style):
    if style=="regular":
        return text
    require(style=="compact","style")
    out=re.sub(r" (?P<op>[-+*]) ",r"\g<op>",text)
    require(ast.dump(ast.parse(out))==ast.dump(ast.parse(text)),"format")
    return out


def versions(src,alt,style="regular"):
    lines=src.splitlines()
    require(len(lines)==len(alt.splitlines()),"lines")
    order=shuffled(len(lines),sha(src))
    def mix(text):
        rows=text.splitlines()
        return "\n".join(rows[j]for j in order)
    full=[formatted(s,style)for s in (src,alt)]
    return dict(full=full,shuffle=[mix(s)for s in full],anon=[formatted(anonymous(s),style)for s in (src,alt)])


def support(d):
    from screening import labels,trials
    r=read(d/"roster.json")
    pool=read(d/"pool.json")
    out={}
    for k,row in r.items():
        for i,a in enumerate(row.get("attempts",[])):
            if a["status"]!="eligible" or a["count"]<4:
                continue
            alt=swap(pool[k]["code"],a["edit"])
            after=trials(alt,row["family"])
            pairs=list(matches(labels(row["family"]),after))
            require(sha(list(after.values()))==a["out"] and len(pairs)==a["count"],"behavior vector")
            out[sha(["impact",k,i])[:16]]=dict(unit=k,idx=i,pairs=pairs)
    save(d/"support.json",out)


def paired(ids,src,alt):
    x,y=[ids("Python function\n"+s+"\n\nWhat integer")for s in (src,alt)]
    return Counter(x)==Counter(y) and sum(a!=b for a,b in zip(x,y))==2


def screen(d):
    r=read(d/"roster.json")
    pool=read(d/"pool.json")
    c=read(d/"support.json")
    allowed={t:["regular","compact"]for t in c}
    for m in MODELS:
        res=resources(m)
        ids=res[2]
        memo={}
        def bag(x):
            if tuple(x)not in memo:
                memo[tuple(x)]=sorted(ids("evaluate("+str(x)+")"))
            return memo[tuple(x)]
        for tag,case in list(c.items()):
            k=case["unit"]
            a=r[k]["attempts"][case["idx"]]
            src=pool[k]["code"]
            alt=swap(src,a["edit"])
            for style in allowed[tag][:]:
                v=versions(src,alt,style)
                if any(not paired(ids,*pair)for pair in v.values()) or v["shuffle"]==v["full"]:
                    allowed[tag].remove(style)
            if not allowed[tag]:
                del c[tag]
                continue
            case["pairs"]=[t for t in case["pairs"]if bag(t["live"])==bag(t["quiet"])]
        print(m,len(c),len({v["unit"]for v in c.values()}),flush=True)
    for t,row in c.items():
        row["format"]=allowed[t][0]
    save(d/"compatible.json",c)


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    if "--worker" in sys.argv:
        support(d)
    else:
        if not (d/"support.json").exists():
            subprocess.run([sys.executable,"-I","-S","-B",str(HOME/"build.py"),str(d),"--worker"],check=True,timeout=150)
        screen(d)
