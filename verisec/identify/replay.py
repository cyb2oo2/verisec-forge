"""Compile anonymous pairs from upstream archives. Outcomes never enter retrieval."""
from pathlib import Path
import json
import re
import subprocess
import argparse
from common import read,save,require,sha,encode,check,ROOT
from archive import CASES,snapshot,manifest
from dependencies import sources


def bundle(k,data,deps):
    p=CASES[k]
    files=[p['unit']]
    vendor=[]
    if k=='d3-format':
        files=[f for f in data if f.startswith("src/") and f.endswith(".js")]
    if k=='color-convert':
        files+=['index.js','route.js']
        vendor=['color-name']
    if k=='color-string':vendor=['color-convert']
    if k=='pretty-ms':vendor=['parse-ms']
    if k=='humanize-string':vendor=['decamelize']
    core={f:data[f].decode("utf-8-sig") for f in files}
    for name in vendor:
        for f in ("index.js","conversions.js"):
            if f in deps[name]:core[f"vendor/{name}/{f}"]=deps[name][f]
    return core


def packet(folder,k,deps):
    p=CASES[k]
    old,new=snapshot(folder,k),snapshot(folder,k,True)
    require(manifest(old)==read("inventory.json")[k], k)
    tests={label:data[p["test"]].decode("utf-8-sig") for label,data in (("prior",old),("later",new))}
    line,=[s for s in tests["later"].splitlines() if sha("+"+s)==p["assertion"]]
    call=p["fn"]+"("+p["args"]+")"
    require(line.count(call)==1 and line not in tests["prior"],"assertion "+k)
    if k=="d3-format":
        require('format.format("~e")' in [s for s in tests["later"].split(line)[0].splitlines() if "var f =" in s][-1],k)
    extra={label:data["src/__snapshots__/dedent.test.ts.snap"].decode() for label,data in
           (("prior",old),("later",new))} if k=="dedent" else {}
    common=dict(key=k,query=p['args'],functionName=p['fn'],target=p['unit'],testFile=p['test'],tests=tests,
                replacement=dict(line=line,newline=line.replace(call,"markValue("+call+")")),extra=extra)
    return {name:dict(common,files=bundle(k,data,deps)) for name,data in (("before",old),("after",new))}


def node(data):
    # No user-installed JS dependencies, no write, network, shell, or child process permission.
    args=["node","--no-warnings","--permission","--experimental-vm-modules","--max-old-space-size=256",str(ROOT/"runner.cjs")]
    p=subprocess.run(args,input=encode(data),stdout=-1,stderr=-1,timeout=12)
    if p.returncode:
        raise RuntimeError(p.stderr.decode("utf-8","replace")[:240])
    return json.loads(p.stdout)


def paired(old,new):
    if not old["normal"] or not new["normal"]:return False
    return sha(old["value"])!=sha(new["value"])


def summarize(result):
    old,new=result["before"],result["after"]
    a,b=old["returned"],new["returned"]
    checks=[]
    for v in (old,new):
        prior=v["tests"]["prior"]
        require(prior["run"]>0, "empty suite")
        checks.append((prior["run"],len(prior["failures"]),prior["queryCalls"]))
    pair=paired(a,b)
    m=old["tests"]["later"]["selected"]
    n=new["tests"]["later"]["selected"]
    direct=(pair and len(m)==len(n)==1 and not m[0]["ok"] and n[0]["ok"]
            and sha(m[0]["expected"])==sha(n[0]["expected"]) and
            sha(a["value"])==sha(m[0]["value"]) and sha(b["value"])==sha(n[0]["value"]))
    prior=checks[0]==checks[1] and all(x[1:]==(0,0) for x in checks)
    return dict(counts=checks,different=pair,regression=direct,old_agreement=prior,eligible=prior and direct)


def blinded(results):
    pairs={}
    for k,r in results.items():
        vals=[r[u]["returned"] for u in ("before","after")]
        if paired(*vals):
            pairs[k]=sorted([v["value"] for v in vals],key=lambda x:sha([416257,k,x]))
    return pairs


def replay(folder):
    check("protocol.lock.json")
    deps=sources(folder)
    out={}
    for k in CASES:
        frames=packet(folder,k,deps)
        results={q:node(v) for q,v in frames.items()}
        results["inputs"]={q:sha(v) for q,v in frames.items()}
        out[k]=results
    return out


def untimed(v):
    return {k:{q:{**z,"returned":{n:x for n,x in z["returned"].items() if n!="ns"}}
               if q!="inputs" else z for q,z in row.items()} for k,row in v.items()}


if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("folder",type=Path)
    a.add_argument("--record",action="store_true")
    args=a.parse_args()
    out=replay(args.folder)
    if args.record:
        require(not (ROOT/"pairs.json").exists(),"no overwrite")
        save("pairs.json",blinded(out))
        (args.folder/"sealed-execution.json").write_bytes(encode(out))
        save("execution.lock.json",dict(files={"executions.json":sha(json.dumps(out,ensure_ascii=False,indent=2,allow_nan=False).encode()+b"\n")}))
    else:
        require(sha(untimed(out))==sha(untimed(read("executions.json"))),"execution drift")
        require(blinded(out)==read("pairs.json"),"pair drift")
    print(len(out),"replayed projects,",len(blinded(out)),"distinguishable pairs")
