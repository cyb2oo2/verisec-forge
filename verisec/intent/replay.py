"""Isolated replay of named, reviewed, hash-checked upstream utility definitions.

Use a disposable offline environment. This is not a sandbox. No use of generated text,
test suite execution, arbitrary imports from the data or whole application startup.
"""
import argparse
import ast
import codecs
import copy
import datetime as dt
from decimal import Decimal
import math
from pathlib import Path
import re
import sys
import textwrap
from time import perf_counter_ns
from types import SimpleNamespace

from common import ROOT, read, save, sha, require, check, encode
from evidence import CASES

AUX_HASH = "1773912b95c769e43e9d75b762a9b54add47f6aba11d5c115e585317ee2adb22"
NO_PAIR = {"pelita", "func_adl"}
HELPERS = {
    "darker": "_validate_opcodes", "vpip": "to_version_tuple",
    "eliottree": "_format_value_raw _format_value_hint",
    "simulators": "day_microseconds",
    "telegram.ongabot": "get_upcoming_date get_weekday_index_from_name",
    "numbers-2-rus": "chopper main_parser get_rubles decimal_parser",
    "cyrillic-transliteration": "__decode_utf8 __encode_utf8",
}
CONSTANTS = {
    "srt": "TS_LEN RGX_TIMESTAMP_MAGNITUDE_DELIM RGX_TIMESTAMP_FIELD RGX_TIMESTAMP_PARSEABLE TS_REGEX",
    "mf2py": "DATE_RE SEC_RE RAWTIME_RE AMPM_RE TIMEZONE_RE TIME_RE DATETIME_RE",
    "striprtf": "destinations charset_map sectionchars specialchars PATTERN HYPERLINKS",
}


class Clock(dt.datetime):
    @classmethod
    def utcnow(cls):
        # Same clock on both revisions, well after a stopped job.
        return cls(2024, 6, 1, 12)


def definitions(data, names, constants=(), mapping=False):
    out = []
    for n in ast.parse(data.decode("utf-8-sig")).body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            require(all(ast.unparse(d) in ("export", "check_type(JSONModelObject)") for d in n.decorator_list),
                    "unexpected decorator")
            n.decorator_list = []
            out.append(n)
        elif isinstance(n, ast.Assign) and (mapping or ast.unparse(n.targets[0]) in constants):
            out.append(n)
        elif mapping and isinstance(n, (ast.Delete, ast.Expr)):
            out.append(n)
    return out


def prepare(folder, k, new):
    import dateutil.parser
    import dateutil.tz
    import six
    from dateutil.relativedelta import relativedelta
    version = "new" if new else "old"
    key = "after" if new else "before"
    pair = folder/"pairs"/k
    src = (pair/version).read_bytes()
    require(sha(src) == read("revisions.json")[k][key], k)
    env = dict(re=re, sys=sys, math=math, six=six, dateutil=dateutil, copy=copy, Decimal=Decimal,
               codecs=codecs, textwrap=textwrap, timedelta=dt.timedelta, datetime=dt.datetime, date=dt.date,
               PY3=True, text_type=str, binary_type=bytes, StringTypes=(str,), relativedelta=relativedelta,
               TimestampParseError=type("TimestampParseError", (ValueError,), {}))
    name = CASES[k]["target"]
    nodes = []
    aux = read("helpers.json")
    require(sha(aux) == AUX_HASH, "auxiliary manifest")
    if k in aux:
        extra = (pair/("helper-"+version)).read_bytes()
        require(sha(extra) == aux[k][key], k)
        if k in ("numbers-2-rus", "cyrillic-transliteration"):
            nodes += definitions(extra, [], mapping=True)
        elif new:
            nodes += definitions(extra, ["delta","human_delta","find_overlap"])
    if k == "holoviews":
        import numpy as np
        import pandas as pd
        env.update(np=np, pd=pd)
    if k == "babel":
        from babel.dates import get_time_format, ParseError
        env.update(datetime=dt, get_time_format=get_time_format, ParseError=ParseError, LC_TIME="en_US")
    if k == "reana-client":
        env["datetime"] = Clock
    if k == "magma" and new:
        import hwtypes
        env.update(hwtypes=hwtypes)
    if k == "vpip" and new:
        from packaging.version import LegacyVersion, Version
        env.update(LegacyVersion=LegacyVersion, Version=Version)
    nodes += definitions(src, [name, *HELPERS.get(k,"").split()], CONSTANTS.get(k,"").split())
    if k == "telegram.ongabot" and new:
        name = "get_upcoming_date"
    future = ast.parse("from __future__ import annotations").body
    module = ast.Module(body=future+nodes, type_ignores=[])
    exec(compile(module, k+"/"+version, "exec", dont_inherit=True), env)
    return env[name], env


def invoke(k, new, prepared, args):
    func, env = prepared
    a, kw = copy.deepcopy(args), {}
    if k == "darker":
        a[0] = list(map(tuple, a[0]))
        if new:
            a.append([])
    if k == "vpip" and new:
        a = list(map(env["Version"], a))
    if k == "rac_aspace":
        record = a[0]
        a[0] = SimpleNamespace(**record, json=lambda: record)
    if k == "ruterstop":
        a = list(map(dt.datetime.fromisoformat, a))
        kw["since"] = a.pop()
    if k == "telegram.ongabot":
        a[0] = dt.date.fromisoformat(a[0])
        if new:
            a.append("wednesday")
    if k == "simulators":
        a[0] = dt.datetime.fromisoformat(a[0]) if isinstance(a[0], str) else dt.timedelta(seconds=a[0])
    if k == "locust":
        a[0] = {int(t): n for t,n in a[0].items()}
    t = perf_counter_ns()
    try:
        v = func(*a, **kw)
        if k in ("darker", "fuzzyfinder"):
            v = list(v)
    except (ValueError, TypeError, OverflowError, KeyError, IndexError, ArithmeticError, UnboundLocalError) as exc:
        return dict(normal=False, error=type(exc).__name__, ns=perf_counter_ns()-t)
    ns = perf_counter_ns()-t
    if isinstance(v, dt.timedelta):
        v = v.total_seconds()
    if isinstance(v, (dt.date, dt.time)):
        v = v.isoformat()
    if isinstance(v, tuple):
        v = list(v)
    if k == "holoviews" and hasattr(v,"tolist"):
        v = v.tolist()
    if k == "magma":
        v = [int(i) for i in v]
    encode(v)
    return dict(normal=True, value=v, ns=ns)


def schedule(k):
    if k in NO_PAIR:
        return
    histories = read("witnesses.json").get(k, [])
    seen = {sha(a) for a,_ in read("anchors.json").get(k, [])}
    for w in histories:
        require(sha(w["args"]) not in seen, "visible witness "+k)
        seen.add(sha(w["args"]))
        yield "history", w["args"]
    for a in read("novel.json")[k]:
        if sha(a) not in seen:
            yield "novel", a
            seen.add(sha(a))


def collect(folder):
    result = {k:[] for k in CASES}
    for k in CASES:
        if k in NO_PAIR:
            continue
        before = prepare(folder,k,False)
        after = prepare(folder,k,True)
        for suite, args in schedule(k):
            row = dict(suite=suite, args=args, before=invoke(k,False,before,args), after=invoke(k,True,after,args))
            result[k].append(row)
    return result


def without_time(results):
    copy_of = copy.deepcopy(results)
    for rows in copy_of.values():
        for c in rows:
            for label in ("before","after"):
                del c[label]["ns"]
    return copy_of


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("cache", type=Path)
    a.add_argument("--record", action="store_true")
    args = a.parse_args()
    check("blind.lock.json")
    if not args.record:
        check("judgments.lock.json")
    sys.path[:0] = [str(args.cache/d) for d in ("deps", "bitdeps")]
    observed = collect(args.cache)
    if args.record:
        require(not (ROOT/"observations.json").exists(), "refuse overwrite")
        save("observations.json", observed)
    else:
        require(sha(without_time(observed)) == sha(without_time(read("observations.json"))), "replay drift")
    print(sum(map(len,observed.values())), "paired unit executions")
