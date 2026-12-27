"""Run only audited, hash-pinned upstream definitions. No model output enters this process."""
from __future__ import annotations
import argparse
import ast
import datetime as dt
from decimal import Decimal
from functools import reduce
import math
from pathlib import Path
import re
import sys
from time import perf_counter_ns
from types import SimpleNamespace as NS
import warnings

from core import read,write,check,digest
from design import CASES,suite

class Position:
    def __init__(self,line,character):
        self.line,self.character=line,character

class Clock:
    @staticmethod
    def utcnow():
        return dt.datetime(2020,2,1,15)

def build(cache,k,side):
    project=read("origins.json")["projects"][k]
    def extract(slot,*names,owner=None):
        f=project["files"][slot]
        data=(cache/k/side/f["path"]).read_bytes()
        if digest(data)!=f["base_sha256" if side=="base" else "patched_sha256"]:
            raise ValueError("unapproved revision")
        tree=ast.parse(data)
        nodes=tree.body
        if owner:
            cls,=[n for n in nodes if isinstance(n,ast.ClassDef) and n.name==owner]
            nodes=cls.body
        keep=[n for n in nodes if isinstance(n,ast.FunctionDef) and n.name in names]
        if len(keep)!=len(names):
            raise ValueError((k,names))
        if owner:
            cls.bases=[]
            cls.keywords=[]
            cls.decorator_list=[]
            cls.body=keep
            keep=[cls]
        env=dict(Position=Position,re=re,math=math,datetime=Clock if k=="clock" else dt.datetime,
                 dt=dt,DT_EPOCH=dt.datetime(1970,1,1),pd=None,Decimal=Decimal,reduce=reduce)
        if k=="interval":
            import pandas as pd
            from pandas.tseries import frequencies
            if pd.__version__!="2.2.3":
                raise ValueError("pin pandas 2.2.3 for historical H/T aliases")
            env.update(pd=pd,frequencies=frequencies)
        # Only selected definitions in verified source bytes are compiled. Never compile predictions.
        exec(compile(ast.Module(keep,[]),"<pinned:"+k+">","exec"),env)
        return env

    if k=="cursor":
        extra=["is_char_beyond_multilingual_plane"] if side=="fixed" else []
        fn=extract(0,"position_from_utf16","utf16_unit_offset","utf16_num_units",*extra)["position_from_utf16"]
        def run(x):
            before,after=x.split("|")
            return fn([before+after],Position(0,len(before.encode("utf-16-le"))//2)).character
        return run
    if k=="calendar":
        fn=extract(0,"datetime_to_iso_string")["datetime_to_iso_string"]
        return lambda x:fn(dt.datetime.fromisoformat(x))
    if k=="clock":
        fn=extract(0,"elapsed_milliseconds")["elapsed_milliseconds"]
        return lambda x:fn(Clock.utcnow()+dt.timedelta(milliseconds=x))
    if k=="sentence":
        fn=extract(0,"match",owner="ASHRATT")["ASHRATT"].match
        return lambda x:bool(fn(["R",x]))
    if k=="interval":
        return extract(0,"_freqstr_to_hours")["_freqstr_to_hours"]
    if k=="archive":
        fn=extract(0,"lookup")["lookup"]
        return lambda x:fn(x.encode("ascii"),0)
    if k=="factor":
        fn=extract(0,"_dot","_dot_reduce","factor",owner="Lexicon")["Lexicon"].factor
        return lambda x:fn({"from":"value","factor":0.5},NS(value=x))
    if k=="angle":
        fn=extract(2,"true_azimuth")["true_azimuth"]
        # Original call site supplies building north and surface angle. The repair adds zone direction.
        return lambda x:fn(x[0],x[2]) if side=="base" else fn(*x)
    if k=="memory":
        return extract(0,"slurm_format_bytes_ceil")["slurm_format_bytes_ceil"]
    if k=="epoch":
        fn=extract(0,"convert_datetime_type")["convert_datetime_type"]
        return lambda x:fn(dt.datetime.fromisoformat(x))
    raise KeyError(k)

def observe(fn,x):
    start=perf_counter_ns()
    try:
        y=fn(x)
        value={"v":y,"type":type(y).__name__}
    except Exception as exc:
        value={"exception":type(exc).__name__}
    return dict(x=x,**value,ns=perf_counter_ns()-start)

def author_checks():
    # These are withheld from generation. Two are explicit component projections.
    return dict(cursor=("😋|😋",1,"offset 2 on a line containing two emoji"),
        calendar=("2022-12-13T01:02:03.666666","2022-12-13T01:02:03Z","whole seconds"),
        clock=(86400000,0,"clock fixed, start one day ahead"),
        sentence=("130533.62",True,"projection from successful ATT timestamp parsing to dispatch predicate"),
        interval=("15T",0.25,"fractional hours"),
        archive=("x64\\Release\\pch.obj\0","x64\\Release\\pch.obj","projection from a Windows archive to one NUL-terminated table entry"),
        factor=(100,50,"type int and value 50 required"),
        angle=([45,30,0],75,"signature extended with zone direction"),
        memory=(12,"1K","sub-KiB positive value"),
        epoch=("2016-05-11T00:00:00+01:00",1462924800000.0,"concrete aware timezone in place of test loop"))

def measure(cache):
    check("protocol.lock.json")
    check("decisions.lock.json")
    check("routes.lock.json")
    seed=read("decisions.lock.json")["seed"]
    fns={(k,side):build(cache,k,side) for k in CASES for side in ("base","fixed")}
    audit={}
    for k,(x,expected,note) in author_checks().items():
        obs={side:observe(fns[k,side],x) for side in ("base","fixed")}
        audit[k]=dict(**obs,expected=expected,note=note)
    examples={k:[dict(expected=y,base=observe(fns[k,"base"],x),fixed=observe(fns[k,"fixed"],x))
                 for x,y in spec[3]] for k,spec in CASES.items()}
    trials=[]
    for i in range(9):
        slate=suite(seed+i)
        trials.append({k:{side:[[observe(fns[k,side],x) for x in group] for group in groups]
                            for side in ("base","fixed")} for k,groups in slate.items()})
    return dict(seed=seed,python=sys.version.split()[0],audit=audit,anchors=examples,trials=trials)

def logical(obj):
    if isinstance(obj,dict):
        return {k:logical(v) for k,v in obj.items() if k not in ("python","ns")}
    if isinstance(obj,list):
        return list(map(logical,obj))
    return obj

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("cache",type=Path)
    p.add_argument("--record",action="store_true")
    args=p.parse_args()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore",FutureWarning)
        result=measure(args.cache)
    if args.record:
        write("observations.json",result)
    elif digest(logical(result))!=digest(logical(read("observations.json"))):
        raise ValueError("changed execution")
    print("executed",sum(1 for t in result["trials"] for p in t.values() for groups in p.values()
                       for group in groups for item in group),"suite calls plus author and old-example checks")
