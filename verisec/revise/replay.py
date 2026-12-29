"""Rebuild a vetted function from a pinned Git snapshot, never a package installation."""
import ast
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import sys
import subprocess
from utils import *
from archive import git,directory,blobs
from mine import parse,simple

def module(path):
    return path.removesuffix(".py").replace("/",".").removesuffix(".__init__")

def snapshot(folder,p,rev):
    r=p["repo"]
    src=p["entry"]
    prefix="src/" if src.startswith("src/") else ""
    file=src.removeprefix(prefix)
    name=module(file)
    top=name.split(".")[0]
    if name=="humanfriendly" and p["fn"]=="parse_length":
        names=git("-C",directory(folder,r),"ls-tree","--name-only","-r",rev,"--",top).decode().splitlines()
        raw=blobs(folder,r,[rev+":"+s for s in names if s.endswith(".py")])
        return name,{module(s.split(":")[1]):[s.endswith("/__init__.py"),v.decode("utf-8-sig")] for s,v in raw.items()}
    if p["fn"] in {"format_node_duration","format_number","limit_length"}:
        text=blobs(folder,r,[rev+":"+src])[rev+":"+src].decode("utf-8-sig")
        f=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==p["fn"])
        require(not f.decorator_list,"decorator")
        return "focal",{"focal":[False,ast.get_source_segment(text,f)]}
    names=[src]
    if top in ("pydash","packaging","wcwidth","python_utils","humanize","more_itertools","toolz"):
        names=git("-C",directory(folder,r),"ls-tree","--name-only","-r",rev,"--",prefix+top).decode().splitlines()
        names=[f for f in names if f.endswith(".py") and not re.search(r"(?i)(test|cli|__main__|scripts|bench|vendor)",f)]
    require(src in names,src)
    raw=blobs(folder,r,[rev+":"+f for f in names])
    payload={".".join(name.split(".")[:n]):[True,""] for n in range(1,len(name.split(".")))}
    for f in names:
        body=raw[rev+":"+f].decode("utf-8-sig")
        m=module(f.removeprefix(prefix))
        if f.endswith("/__init__.py") and m==top and top!="pydash":
            body=""
        payload[m]=[f.endswith("/__init__.py"),body]
    return name,payload

def run(folder,p,side,calls):
    name,sources=snapshot(folder,p,p[side])
    f=importlib.util.find_spec("typing_extensions")
    data=dict(mod=name,sources=sources,fn=p["fn"],args=calls,typing=str(Path(f.origin).parent) if f else None)
    c=subprocess.run([sys.executable,"-I","-B","-S",str(ROOT/"worker.py")],input=encode(data),capture_output=True,timeout=6)
    if c.returncode:raise ValueError(c.stderr.decode("utf8","replace").splitlines()[-1][:170])
    return json.loads(c.stdout),sha(sources)

def equal(a,b):
    try:
        x,y=ast.literal_eval(a),ast.literal_eval(b)
        return (isinstance(x,bool)==isinstance(y,bool)) and x==y
    except Exception:return False

def verify(folder,p):
    calls=sorted([*p["old"],*p["new"]])
    out={}
    for side in "bc":
        out[side],out[side+"hash"]=run(folder,p,side,calls)
    out["label"]={}
    for group in ("old","new"):
        for a,x in p[group].items():
            before,after=[out[s][a].get("value") for s in "bc"]
            y=x["y"]
            if not equal(y,after):label="unverified"
            elif before is None:label="exception"
            elif equal(before,y):label="stable"
            else:label="wrong"
            out["label"][a]=label
    return out

def key(x):return x["c"][:7]+"-"+x["fn"]

def candidates(d):
    return {key(x):x for f in sorted((d/"scan").glob("*.json")) for x in json.loads(f.read_bytes())["rows"]}

def screen(args):
    k,p,d=args
    path=d/"results"/(k+".json")
    if not path.exists():
        try:
            out=verify(d,p)
            path.write_bytes(encode(out))
        except Exception as e:
            print(k,str(e)[:115],flush=True)
            return
    out=json.loads(path.read_bytes())
    labels=out["label"]
    print(k,"stable",sum(labels[a]=="stable" for a in p["old"]),"/",len(p["old"]),
          "new","".join(labels[a][0] for a in p["new"]),flush=True)

if __name__=="__main__":
    d=Path(sys.argv[1])
    (d/"results").mkdir(exist_ok=True)
    rows=candidates(d)
    names=(ROOT/"shortlist.txt").read_text().split()
    selected=[(k,p,d) for k,p in rows.items() if any(k==a or k.startswith(a+"-") for a in names)]
    with ThreadPoolExecutor(5) as pool:list(pool.map(screen,selected))
