"""Check the two real failures against actual developer test functions.

Use a disposable environment with -X utf8. Only these two explicitly reviewed
module/test combinations are supported. Test output is never a model input.
"""
import argparse
import ast
import contextlib
import io
from pathlib import Path
import re
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import patch
from common import sha, check, read, save, ROOT, require
from evidence import CASES, excerpts
from rebuild import apply, blob, records

JOBS = "reana-client"
RTF = "striprtf"
ARCHIVES = "06303a335ca1ceda3233d13e2504ee65b23e9f39ec3dfabba31203a19395a450"
SEARCH = {JOBS: rb"(?i)run_stopped_at", RTF: rb"(?i)fcharset134|cp936|gb2312"}


def inputs(folder,k):
    p = CASES[k]
    archive = folder/"archives"/(p["base"]+".tgz")
    if not archive.exists():
        import requests
        u = f"https://codeload.github.com/{p['repo']}/tar.gz/{p['base']}"
        r = requests.get(u,timeout=90)
        r.raise_for_status()
        archive.parent.mkdir(exist_ok=True,parents=True)
        archive.write_bytes(r.content)
    with tarfile.open(archive) as a:
        data = {m.name.split("/",1)[1]:a.extractfile(m).read() for m in a
                if m.isfile() and "/" in m.name and m.size < 8_000_000}
    return data


def membership(data):
    return {f:sha(b) for f,b in data.items()}


def check_version(k, src, tests, fresh):
    pkg, sub = ("reana_client","utils") if k == JOBS else ("striprtf","striprtf")
    mod = ModuleType(pkg+"."+sub)
    parent = ModuleType(pkg)
    setattr(parent,sub,mod)
    if k == JOBS:
        # Omit unrelated application imports. Keep the target text and its datetime dependency.
        node, = [n for n in ast.parse(src).body if isinstance(n,ast.FunctionDef) and n.name==CASES[k]["target"]]
        unit = "from datetime import datetime\nfrom typing import Dict, Optional\n"+ast.get_source_segment(src.decode(),node)
    else:
        unit = src
    exec(compile(unit,CASES[k]["path"],"exec"),mod.__dict__)
    cases = {}
    with patch.dict(sys.modules,{pkg:parent,mod.__name__:mod}), contextlib.redirect_stdout(io.StringIO()):
        for f,b in tests.items():
            test = ModuleType(Path(f).stem)
            exec(compile(b,f,"exec"),test.__dict__)
            if k == JOBS:
                for name,v in vars(test).items():
                    if name.startswith("test_"):
                        try:
                            v()
                            state = "pass"
                        except AssertionError:
                            state = "fail"
                        cases[f+"::"+name]=state
            else:
                for suite in unittest.TestLoader().loadTestsFromModule(test):
                    for case in suite:
                        result = case.run()
                        require(result.testsRun==1 and not result.skipped,case.id())
                        state = (result.errors[0][1].strip().splitlines()[-1] if result.errors
                                 else "fail" if result.failures else "pass")
                        cases[f+"::"+case.id().split(".",1)[1].replace(".", "::")] = state
    require(fresh in cases, "regression assertion")
    return dict(regression=cases.pop(fresh),prior=cases)


def audit(folder,k,r):
    p, data = CASES[k],inputs(folder,k)
    manifest = read("history_sources.json")
    require(sha(manifest)==ARCHIVES and membership(data)==manifest[k], k)
    require(data[p["path"]]==(folder/"pairs"/k/"old").read_bytes(), k)
    require(sha(r["test_patch"])==read("revisions.json")[k]["tests"], k)
    files = {name: b for name,b in data.items() if re.fullmatch(r"tests/test_[^/]+\.py",name)
             and (k == RTF or name=="tests/test_utils.py")}
    diff, = r["test_patch"].split("diff --git ")[1:]
    if k==JOBS:
        test = "tests/test_utils.py"
        original = files[test]
        files[test] = apply(original,diff)
        require(all(line.startswith((" ","+")) for line in diff.split("@@")[-1].splitlines()[1:]), k)
    else:
        test = "tests/test_issue_53.py"
        files[test] = apply(b"",diff.replace("index 0000000..","index "+blob(b"")+"..",1))
    fresh = read("witnesses.json")[k][0]["test"]
    needle = SEARCH[k]
    base = {n:b for n,b in data.items() if re.search(r"(?i)\.(?:py|rst|md|txt|rtf|yaml|yml|json)$", n)}
    out = dict(test=test,query=needle.decode(),files=len(base),test_blob=sha(files[test]),
               matches={n:len(re.findall(needle,b)) for n,b in base.items() if re.search(needle,b)},
               prompt_matches=[t for t,s in excerpts(folder/"base",p).items() if re.search(needle,s.encode())])
    with TemporaryDirectory() as workspace:
        for name,b in data.items():
            if k==RTF and re.fullmatch(r"tests/(rtf|text)/[A-Za-z0-9_ .-]+\.(rtf|txt)",name):
                dest = Path(workspace)/name
                dest.parent.mkdir(exist_ok=True, parents=True)
                dest.write_bytes(b)
        for side,v in (("before","old"),("after","new")):
            src=(folder/"pairs"/k/v).read_bytes()
            require(sha(src)==read("revisions.json")[k][side],k)
            with contextlib.chdir(workspace):
                out[side]=check_version(k,src,files,fresh)
    return out


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("folder",type=Path)
    a.add_argument("shards",type=Path)
    a.add_argument("--record",action="store_true")
    args=a.parse_args()
    check("judgments.lock.json")
    rows=records(args.shards)
    results={k:audit(args.folder.resolve(),k,rows[k]) for k in SEARCH}
    if args.record:
        require(not (ROOT/"history.json").exists(), "no overwrite")
        save("history.json",results)
    else:
        require(results==read("history.json"), "test drift")
    for k,h in results.items():
        print(k,h["matches"])
        for label in ("before","after"):
            s=h[label]
            print(label,s["regression"],len(s["prior"]),{name:state for name,state in s["prior"].items() if state!="pass"})
