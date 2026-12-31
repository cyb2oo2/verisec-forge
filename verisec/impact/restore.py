"""Recover pinned declarations, replay both versions and recover unlabeled packets."""
import sys
import re
from pathlib import Path
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from panel import *
from harvest import extract
import warnings
import subprocess


def fetch(d,k,r):
    repo,rev,path=r["repo"],r["rev"],r["file"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+",repo)and re.fullmatch("[0-9a-f]{40}",rev),"pin")
    folder=directory(d,repo)
    if not folder.exists():
        git("init","--bare",folder)
    try:
        git("-C",folder,"cat-file","-e",rev+"^{commit}")
    except subprocess.CalledProcessError:
        git("-C",folder,"fetch","--depth=1","--no-tags","--quiet","https://github.com/"+repo+".git",rev)
    name=rev+":"+path
    u=dict(extract(blobs(d,repo,[name])[name],repo,rev,path))[k]
    require(all(r[a]==b for a,b in u["meta"].items()),"extracted metadata")
    return k,u


def write(d,f,obj):
    if (d/f).exists():
        require(read(d/f)==obj,"changed "+f)
    else:
        save(d/f,obj)


if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    check("protocol")
    d=Path(sys.argv[1]).resolve()
    p=read("panel.json")
    if "--worker" in sys.argv:
        result,_=execute(p,read(d/"selected.json"))
        require(result==read("truth.json"),"old, new or probe mismatch")
    else:
        (d/"git").mkdir(parents=True,exist_ok=True)
        with ThreadPoolExecutor(8) as pool:
            units=dict(pool.map(lambda s:fetch(d,s["unit"],p["roster"][s["unit"]]),p["selected"]))
        write(d,"selected.json",units)
        calls=data(p,units)
        require(sha(calls)==read("manifest.json")["packet"],"packet")
        write(d,"packet.json",calls)
        print(len(units),"pins and",len(calls),"unlabeled prompts verified.",flush=True)
        if "--execute" in sys.argv:
            subprocess.run([sys.executable,"-B","-I","-S",str(HOME/"restore.py"),str(d),"--worker"],check=True,timeout=180)
        if "--tokens" in sys.argv:
            for m in MODELS:
                _,sig=signatures(m,p,calls)
                require(sig==read("tokens/"+m+".json"),"token drift")
