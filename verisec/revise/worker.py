"""Isolated child for reviewed utility code. Model text is never imported here."""
import ast
import builtins
import collections
import collections.abc
import contextlib
import dataclasses
import importlib.abc
import importlib.util
import inspect
import json
import math
import os
import re
import sys
import typing

job=json.loads(sys.stdin.buffer.read())
sys.setrecursionlimit(600)
sys.dont_write_bytecode=True
if job.get("typing"):
    sys.path.append(job["typing"])
root=os.path.realpath(sys.base_prefix)

def audit(event,args):
    if event in ("subprocess.Popen","os.system","os.startfile","os.spawn","os.mkdir","os.remove","os.rename","os.chdir","os.exec","os.kill") or event.startswith("socket."):
        raise PermissionError(event)
    if event=="open":
        p,mode,flags=args
        if flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC):raise PermissionError("write")
        if isinstance(p,str) and not (os.path.abspath(p).startswith(root+os.sep) or
            (job.get("typing") and os.path.abspath(p)==os.path.join(job["typing"],"typing_extensions.py"))):
            raise PermissionError("read")
sys.addaudithook(audit)

class Modules(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def find_spec(self,fullname,path,target=None):
        if fullname in job["sources"]:
            return importlib.util.spec_from_loader(fullname,self,is_package=job["sources"][fullname][0])
    def create_module(self,spec):return None
    def exec_module(self,mod):
        _,src=job["sources"][mod.__name__]
        mod.__file__=mod.__name__.replace(".","/")+".py"
        exec(compile(src,mod.__file__,"exec"),mod.__dict__)

sys.meta_path.insert(0,Modules())
with contextlib.redirect_stdout(sys.stderr):
    fn=getattr(importlib.import_module(job["mod"]),job["fn"])
    out={}
    for a in job["args"]:
        try:
            result=fn(*ast.literal_eval(a))
            s=repr(result)
            if len(s)>1200:raise ValueError("output length")
            ast.literal_eval(s)
            out[a]=dict(value=s)
        except Exception as err:
            out[a]=dict(error=type(err).__name__)
sys.stdout.buffer.write(json.dumps(out,ensure_ascii=True,sort_keys=True).encode())
