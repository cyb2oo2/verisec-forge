"""Git only. Locate small historical changes and added check inputs, never print future values."""
import os
from pathlib import Path
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from common import read,save,require,sha,ROOT
FRAME=read("frame.json")["projects"]


def repo(folder,r):
    return folder/"git"/r.replace("/","__")


def run(*args,timeout=90):
    return subprocess.run(["git","-c","credential.helper=","-c","core.autocrlf=false",*map(str,args)],
                          env=dict(os.environ,GIT_TERMINAL_PROMPT="0",GCM_INTERACTIVE="Never"),
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True).stdout


def fetch(folder,r):
    try:
        loc=repo(folder,r)
        if not loc.exists():
            run("clone","--quiet","--bare","--no-tags","--single-branch",f"https://github.com/{r}.git",loc,timeout=105)
        return run("-C",loc,"rev-parse","HEAD").decode().strip()
    except (subprocess.SubprocessError,OSError):
        return None


def download(folder):
    (folder/"git").mkdir(exist_ok=True,parents=True)
    with ThreadPoolExecutor(max_workers=5) as pool:
        keys=[r for r,g in FRAME.items() if g!="excluded"]
        for i,(r,rev) in enumerate(zip(keys,pool.map(lambda r: fetch(folder,r),keys))):
            print(i,r,(rev or "missing")[:8],flush=True)


if __name__=="__main__":
    import sys
    download(Path(sys.argv[1]))
