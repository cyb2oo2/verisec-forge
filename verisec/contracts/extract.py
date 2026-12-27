"""Reconstruct selected units from immutable package members. Never install dependency code."""
from __future__ import annotations
import argparse
import ast
import datetime as dt
from decimal import Decimal
import io
import math
from pathlib import Path
import re
import string
import tarfile
import time
import unicodedata
import zipfile
from common import ROOT,read,save,sha,require

def obtain(p,r):
    import requests
    url=r["artifact"]
    require(url.startswith("https://files.pythonhosted.org/packages/"),url)
    for n in range(4):
        try:
            response=requests.get(url,timeout=50)
            response.raise_for_status()
            break
        except requests.RequestException:
            if n==3:
                raise
            time.sleep(2**n)
    blob=response.content
    require(sha(blob)==r["archive_sha256"],"wrong archive")
    stream=io.BytesIO(blob)
    if zipfile.is_zipfile(stream):
        with zipfile.ZipFile(stream) as z:
            source=z.read(r["member"])
    else:
        stream.seek(0)
        with tarfile.open(fileobj=stream) as z:
            source=z.extractfile(r["member"]).read()
    require(sha(source)==r["file_sha256"],"wrong member")
    p.parent.mkdir(exist_ok=True,parents=True)
    p.write_bytes(source)

def program(cache,k,r,fetch=False):
    p=cache/(k+".py")
    if fetch and not p.exists():
        obtain(p,r)
    data=p.read_bytes()
    require(sha(data)==r["file_sha256"],k)
    names=set([r["target"],*r["helpers"]])
    keep=[]
    for node in ast.parse(data.decode("utf-8-sig")).body:
        if isinstance(node,ast.FunctionDef) and node.name in names:
            require(not node.decorator_list,k)
            if node.name==r["target"]:
                require(sha(ast.get_docstring(node))==r["doc_sha256"],k)
                require([node.lineno,node.end_lineno]==r["lines"],k)
            if ast.get_docstring(node):
                node.body=node.body[1:]
            node.returns=None
            for a in node.args.args+node.args.kwonlyargs+node.args.posonlyargs:
                a.annotation=None
            keep.append(node)
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            if node.targets[0].id in names:
                keep.append(node)
    require(len(keep)==len(names),k)
    return ast.unparse(ast.Module(keep,[]))

def arguments(k,x):
    if k=="datetime-truncate":
        return [dt.datetime.fromisoformat(x[0]),x[1]]
    if k=="Werkzeug" and isinstance(x[0],str):
        return [dt.timedelta(seconds=7.5)]
    return x

def call(k,r,x):
    return r["target"]+"("+", ".join(repr(a) for a in arguments(k,x))+")"

def measure(cache,fetch=False):
    projects=read("projects.json")
    records={}
    for k,r in projects.items():
        body=program(cache,k,r,fetch)
        globs=dict(math=math,re=re,string=string,timedelta=dt.timedelta,ceil=math.ceil,Decimal=Decimal,
                   unicodedata=unicodedata,StatisticsError=ValueError)
        # Compiled only after validating the full member of a pre-reviewed upstream release.
        exec(compile(body,"<reviewed:"+k+">","exec"),globs)
        target=globs[r["target"]]
        ys=[]
        elapsed=[]
        for x in r["args"]:
            args=arguments(k,x)
            start=time.perf_counter_ns()
            v=target(*args)
            elapsed.append(time.perf_counter_ns()-start)
            if isinstance(v,dt.datetime):
                v=v.isoformat()
            ys.append(v)
        require(sha(ys)==sha(r["expected"]),(k,ys))
        require((ys[1]==ys[0])!=(ys[2]==ys[0]),k)
        records[k]=dict(body=sha(body),values=ys,calls=[call(k,r,x) for x in r["args"]],ns=elapsed)
    return records

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("cache",type=Path)
    p.add_argument("--fetch",action="store_true")
    p.add_argument("--record",action="store_true")
    a=p.parse_args()
    v=measure(a.cache,a.fetch)
    if a.record:
        require(not (ROOT/"observed.json").exists(),"refuse overwrite")
        save("observed.json",v)
    else:
        for k,actual in v.items():
            expected=read("observed.json")[k]
            for field in ("values","calls","body"):
                require(sha(actual[field])==sha(expected[field]),(k,field))
    print(f"Verified {len(v)*3} calls from {len(v)} reviewed sources")
