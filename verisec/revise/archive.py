"""Acquire a bounded, metadata-only historical frame prior to model assessment."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import subprocess
import os
import sys
from utils import *

def git(*args,data=b"",timeout=140):
    import requests
    env=dict(os.environ,GIT_TERMINAL_PROMPT="0",GCM_INTERACTIVE="Never")
    proxy=requests.utils.get_environ_proxies("https://github.com").get("https")
    if proxy:env["HTTPS_PROXY"]=proxy
    return subprocess.run(["git","-c","credential.helper=","-c","core.autocrlf=false",*map(str,args)],
        env=env,capture_output=True,input=data,timeout=timeout,check=True).stdout

def directory(d,r):
    return d/"git"/r.replace("/","__")

def get(d,r,depth=None):
    path=directory(d,r)
    depth=depth or (1250 if r.lower().split("/")[1] not in ("django","matplotlib","scikit-learn","numpy","mypy","networkx","yt-dlp") else 450)
    try:
        if not path.exists():
            git("clone","--bare","--quiet","--no-tags","--single-branch",f"--depth={depth}",
                "https://github.com/"+r+".git",path)
        return git("-C",path,"rev-parse","HEAD").decode().strip()
    except Exception:return None

def blobs(folder,repo,patterns):
    files=list(dict.fromkeys(patterns))
    if not files:return {}
    buf=git("-C",directory(folder,repo),"cat-file","--batch",data=("\n".join(files)+"\n").encode())
    out={}
    i=0
    for k in files:
        a=buf.index(b"\n",i)
        h=buf[i:a]
        i=a+1
        if h.endswith(b" missing"):continue
        obj,typ,n=h.split()
        require(typ==b"blob",k)
        n=int(n)
        out[k]=buf[i:i+n]
        i+=n+1
    require(i==len(buf),repo)
    return out

if __name__=="__main__":
    d=Path(sys.argv[1])
    (d/"git").mkdir(exist_ok=True,parents=True)
    extra="--fresh" in sys.argv
    repos=(ROOT/("fresh.txt" if extra else "sources.txt")).read_text().split()
    require(len({norm(x) for x in repos})==len(repos) and not set(map(norm,repos))&used(),"duplicate")
    with ThreadPoolExecutor(6) as pool:
        jobs={pool.submit(get,d,r,550 if extra else None):r for r in repos}
        tips={}
        for j in as_completed(jobs):
            r=jobs[j]
            tips[r]=j.result()
            print(len(tips),r,bool(tips[r]),flush=True)
            (d/"tips.json").write_bytes(encode(tips))
