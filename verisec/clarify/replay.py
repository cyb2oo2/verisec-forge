"""Run pinned modules and hold back answer-bearing artifacts until the policy is fixed."""
from utils import read,ROOT,Path,sha,encode,require,json,re,save
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

OPS={
    "single":"Use only the first argument.",
    "defaultOptions":"Ignore a trailing options object.",
    "trim":"Trim the initial string argument.",
    "lower":"Lowercase the first string argument.",
    "words":"Normalize hyphen, dot, underscore or whitespace runs to single spaces in the initial string.",
    "ascii":"Keep only printable ASCII in the initial string.",
    "asNumber":"Read the first numeric string as a number.",
    "asString":"Convert the first numeric or boolean argument to text.",
    "unsigned":"Use the absolute value of the first number.",
    "integer":"Truncate the initial number to an integer.",
    "noPrecision":"Replace a numeric second argument with zero.",
    "reverse":"Swap the first two same-type arguments."
}
PROJECTS=read("projects.json")


def packet(p,raw,side):
    mods={f:raw[p[side]+":"+f].decode("utf-8-sig") for f in p["snapshots"][side] if f!=p["test"]}
    return dict(entry=p["unit"][0],method=p["method"],files=mods,operators=["identity",*OPS],
                calls=[x["args"] for x in p["calls"]])


def evaluate(inputs):
    q=subprocess.run(["node","--permission","--no-warnings","--experimental-vm-modules",
        "--max-old-space-size=192",str(ROOT/"replay.cjs")],input=encode(inputs),capture_output=True,timeout=10)
    if q.returncode:raise ValueError(q.stderr.decode("utf8","replace")[:500])
    return json.loads(q.stdout)


def evidence(folder,p,raw):
    from collect import git,directory
    from mine import blobs
    repo=p["repo"]
    files=git("-C",directory(folder,repo),"ls-tree","--name-only",p["base"]).decode().splitlines()
    name=next((f for f in files if f.lower() in ("readme.md","readme","readme.markdown")),None)
    # Purpose descriptions only. Avoid literal examples and code fences.
    desc=""
    if name:
        rawdoc=blobs(folder,repo,[p["base"]+":"+name])[p["base"]+":"+name]
        lines=rawdoc.decode("utf-8","replace").splitlines()
        selected=[]
        for i,l in enumerate(lines[:55]):
            if "```" in l:break
            if 20<=len(l)<=260 and not re.search(r'https?:|\\|\[|[{}()=<>`]|\d',l):
                selected.append([i+1,l.strip()])
                if len(selected)==2:break
        desc="\n".join(l for i,l in selected)[:300]
    entry=p["unit"][0]
    code=raw[p["base"]+":"+entry].decode("utf-8-sig")
    src="\n".join(z.strip() for z in code.splitlines() if z.strip() and not z.strip().startswith(("//","/*","*")))
    return dict(doc=name,lines=[i for i,l in selected] if name else [],description=desc,src=src[:760])


def execute(folder):
    from panel import restore
    items=list(restore(folder))
    secrets={k:y for k,p,raw,y in items}
    require(sha(secrets)==read("answers.digest.json")["digest"],"hidden answers")
    jobs={(k,s):packet(p,raw,s) for k,p,raw,y in items for s in ("base","change")}
    rows={}
    with ThreadPoolExecutor(4) as pool:
        procs={q:pool.submit(evaluate,x) for q,x in jobs.items()}
        for (k,s),job in procs.items():
            try:
                rows.setdefault(k,{})[s]=job.result()
            except Exception as e:
                print(k,s,str(e)[:220],flush=True)
                raise
    views={k:evidence(folder,p,raw) for k,p,raw,y in items}
    return rows,secrets,views


def untimed(rows):
    return {k:{s:v["rows"] for s,v in d.items()} for k,d in rows.items()}


if __name__=="__main__":
    d=Path(sys.argv[1])
    rows,answers,views=execute(d)
    digest=dict(replays=sha(untimed(rows)),answers=sha(answers),views=sha(views))
    if "--seal" in sys.argv:
        require(not (ROOT/"observations.digest.json").exists(),"sealed")
        (d/"pending.json").write_bytes(encode(dict(replays=rows,answers=answers,views=views)))
        save("observations.digest.json",digest)
    else:
        require(digest==read("observations.digest.json"),"replay drift")
    print(len(rows),"revision pairs verified including identity rechecks.")
