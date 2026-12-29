"""Build a frame from npm metadata and obtain read-only Git archives."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils import ROOT,require,read,sha,prior,norm,Path,encode,json,re
import os
import subprocess
import sys

EXCLUDE={"stdlib-js/stdlib","nodejs/node","es-tooling/es-toolkit","rollup/rollup","microsoft/typescript","denoland/deno","lodash/lodash","nodejs/undici","angular/angular","jshttp/mime-db","npm/cli","sindresorhus/type-fest","microsoft/vscode"}
OLD=prior()


def resolve(folder,name):
    import requests
    p=folder/"metadata"/(name+".json")
    if not p.exists():
        try:
            r=requests.get("https://registry.npmjs.org/"+name+"/latest",timeout=14)
            r.raise_for_status()
            d=r.json()
            text=d.get("repository") or ""
            if isinstance(text,dict):
                text=text.get("url","")
            m=re.search(r"github.com[/:]([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)",text)
            if not m:
                return None
            repo=re.sub(r"\.git$","",m[1])
            if repo.lower() in EXCLUDE or norm(repo) in OLD or any(q.startswith(".") for q in repo.split("/")):
                return None
            p.write_bytes(encode(dict(repo=repo,version=d.get("version"),license=str(d.get("license",""))[:45])))
        except Exception:
            return None
    return json.loads(p.read_bytes())


def git(*a,timeout=80,input=None):
    import requests
    env=dict(os.environ,GIT_TERMINAL_PROMPT="0",GCM_INTERACTIVE="Never")
    proxy=requests.utils.get_environ_proxies("https://github.com").get("https")
    if proxy:
        env["HTTPS_PROXY"]=proxy
    return subprocess.run(["git","-c","credential.helper=","-c","core.autocrlf=false",*map(str,a)],
        capture_output=True,input=input if input is not None else b"",env=env,check=True,timeout=timeout).stdout


def directory(folder,repo):
    return folder/"git"/repo.replace("/","__")


def clone(folder,repo):
    loc=directory(folder,repo)
    try:
        if not loc.exists():
            git("clone","--quiet","--bare","--no-tags","--single-branch","--depth=110",
                f"https://github.com/{repo}.git",loc,timeout=70)
        return git("-C",loc,"rev-parse","HEAD").decode().strip()
    except Exception:
        return None


if __name__=="__main__":
    folder=Path(sys.argv[1])
    for q in ("git","metadata"):
        (folder/q).mkdir(parents=True,exist_ok=True)
    names=[s for s in (ROOT/"names.txt").read_text().split() if norm(s) not in OLD]
    print(len(names),"new names",flush=True)
    checked={}
    sources={}
    with ThreadPoolExecutor(10) as pool, ThreadPoolExecutor(7) as downloads:
        builds={}
        jobs={pool.submit(resolve,folder,n):n for n in names}
        for job in as_completed(jobs):
            d=job.result()
            checked[jobs[job]]=d
            if d and d["repo"].lower() not in sources:
                sources[d["repo"].lower()]=d["repo"]
                builds[downloads.submit(clone,folder,d["repo"])]=d["repo"]
        print(len(builds),"repos",flush=True)
        (folder/"registry.json").write_bytes(encode(checked))
        tips={}
        for num,j in enumerate(as_completed(builds),1):
            tips[builds[j]]=j.result()
            if num%30==0:
                print(num,"checked",sum(bool(x) for x in tips.values()),"cloned",flush=True)
            (folder/"tips.json").write_bytes(encode(tips))
    print("done",len(tips),sum(bool(v) for v in tips.values()),flush=True)
