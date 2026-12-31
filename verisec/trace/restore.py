"""Rebuild the 60 immutable Python source views and chat prompts, optionally replay return values."""
from concurrent.futures import ThreadPoolExecutor
import re
import subprocess
import warnings
from tasks import *
from mine import extract,git,directory,blobs


def rebuild(d, frame):
    keys=sorted(u for p in frame["pairs"] for u in p["units"])
    (d/"git").mkdir(exist_ok=True,parents=True)
    def fetch(k):
        source=frame["roster"][k]
        repo,ref=source["repo"],source["rev"]
        require(re.fullmatch(r"[\w.-]+/[\w.-]+",repo) and re.fullmatch("[0-9a-f]{40}",ref),"source")
        path=directory(d,repo)
        if not path.exists():
            git("init","--bare",path)
        try:
            git("-C",path,"cat-file","-e",ref+"^{commit}")
        except subprocess.CalledProcessError:
            git("-C",path,"fetch","--quiet","--no-tags","--depth=1","https://github.com/"+repo+".git",ref)
        obj=ref+":"+source["file"]
        raw=blobs(d,repo,[obj])[obj]
        found=[]
        for meta,clean,view in extract(raw):
            meta.update(repo=repo,rev=ref,file=source["file"])
            if sha(meta)[:14]==k and all(source[name]==value for name,value in meta.items()):
                found.append(dict(meta=meta,plain=clean,code=view))
        require(len(found)==1,"pin mismatch "+k)
        return k,found[0]
    with ThreadPoolExecutor(8) as pool:
        return dict(pool.map(fetch,keys))


def write_or_check(path,obj):
    if path.exists():
        require(read(path)==obj,path.name)
    else:
        save(path,obj,True)


if __name__=="__main__":
    warnings.simplefilter("ignore",SyntaxWarning)
    check("protocol")
    d=Path(sys.argv[1]).resolve()
    frame=read("frame.json")
    units=rebuild(d,frame)
    write_or_check(d/"selected.json",units)
    views={k:v["code"] for k,v in units.items()}
    write_or_check(d/"views.json",views)
    catalog,packet=emit(d)
    require(catalog==read("catalog.json") and sha(packet)==read("packet.lock.json")["packet"],"tasks")
    write_or_check(d/"packet.json",packet)
    from probe import lexical
    require(lexical(catalog,views)==(ROOT/"text.f32").read_bytes(),"text control")
    print(len(views),"source bodies and",len(catalog["entries"]),"prompts verified",flush=True)
    if "--execute" in sys.argv:
        subprocess.run([sys.executable,"-B","-I","-S",str(ROOT/"replay.py"),str(d)],check=True,timeout=240)
