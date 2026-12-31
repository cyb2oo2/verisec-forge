"""Rebuild public pinned inputs. The downloaded repository is never imported."""
from concurrent.futures import ThreadPoolExecutor
import re
import subprocess
import warnings
from packet import *
from corpus import extract,git,directory,blobs


def fetch(d,k,m):
    repo,rev,path=m["repo"],m["rev"],m["file"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+",repo) and re.fullmatch("[0-9a-f]{40}",rev),"pin")
    folder=directory(d,repo)
    if not folder.exists():
        git("init","--bare",folder)
    try:
        git("-C",folder,"cat-file","-e",rev+"^{commit}")
    except subprocess.CalledProcessError:
        git("-C",folder,"fetch","--depth=1","--no-tags","--quiet","https://github.com/"+repo+".git",rev)
    name=rev+":"+path
    row=dict(extract(blobs(d,repo,[name])[name],repo,rev,path))[k]
    require(all(m[a]==b for a,b in row["meta"].items()),"declaration drift")
    return k,row


def write(d,f,obj):
    if (d/f).exists():
        require(read(d/f)==obj,"changed "+f)
    else:
        save(d/f,obj)


if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    check("protocol")
    d=Path(sys.argv[1]).resolve()
    (d/"git").mkdir(parents=True,exist_ok=True)
    p=read("panel.json")
    with ThreadPoolExecutor(8) as pool:
        data=dict(pool.map(lambda r:fetch(d,r["unit"],p["roster"][r["unit"]]),p["selected"]))
    write(d,"selected.json",data)
    packet,rows=build(p,data)
    require(read("questions.json")==rows and sha(packet)==read("packet.lock.json")["packet"],"chat drift")
    write(d,"packet.json",packet)
    print(len(data),"pinned declarations and",len(packet),"prompts recovered.",flush=True)
    if "--execute" in sys.argv:
        subprocess.run([sys.executable,"-B","-I","-S",str(HOME/"replay.py"),str(d)],check=True,timeout=300)
