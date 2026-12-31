"""Recover selected revisions from upstream Git objects. Rebuild prompts and optionally replay in isolation."""
from concurrent.futures import ThreadPoolExecutor
import re
import subprocess
import warnings
from base import *
from source import extract, directory, git, blobs
from make import build


def recover(d,k,m):
    repo,rev,path=m["repo"],m["rev"],m["file"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+",repo) and re.fullmatch("[0-9a-f]{40}",rev),"pin")
    folder=directory(d,repo)
    if not folder.exists():
        git("init","--bare",folder)
    try:
        git("-C",folder,"cat-file","-e",rev+"^{commit}")
    except subprocess.CalledProcessError:
        git("-C",folder,"fetch","--quiet","--depth=1","--no-tags","https://github.com/"+repo+".git",rev)
    name=rev+":"+path
    raw=blobs(d,repo,[name])[name]
    candidates=dict(extract(raw,repo,rev,path))
    u=candidates[k]
    require(all(m[a]==v for a,v in u["meta"].items()),"reconstruction")
    return k,u


def store(path,obj):
    if path.exists():
        require(read(path)==obj,"cached "+str(path))
    else:
        save(path,obj)


if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    check("protocol")
    d=Path(sys.argv[1]).resolve()
    (d/"git").mkdir(exist_ok=True,parents=True)
    panel=read("panel.json")
    units=[r["unit"] for r in panel["selected"]]
    with ThreadPoolExecutor(8) as pool:
        selected=dict(pool.map(lambda k:recover(d,k,panel["roster"][k]),units))
    store(d/"selected.json",selected)
    packet,queries=build(panel,selected)
    require(sha(packet)==read("packet.lock.json")["packet"] and queries==read("questions.json"),"prompt recovery")
    store(d/"packet.json",packet)
    print(len(selected),"source bodies and",len(packet),"prompts reconstructed.",flush=True)
    if "--execute" in sys.argv:
        subprocess.run([sys.executable,"-B","-I","-S",str(HOME/"execute.py"),str(d)],check=True,timeout=210)
