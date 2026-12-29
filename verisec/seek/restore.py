"""Recreate the 29 pinned views. No checkout, update, installed dependencies or calls to Go."""
from concurrent.futures import ThreadPoolExecutor
import sys
from archive import directory,blobs,git
from mine import functions
from domain import *

def restore(d):
    frame=read("frame.json")
    def get(p):
        r=p["repo"]
        require(re.fullmatch(r"[\w.-]+/[\w.-]+",r),"repository")
        path=directory(d,r)
        if not path.exists():git("init","--bare",path)
        ref=p.get("c",p["b"])
        def head():return git("-C",path,"show","-s","--format=%H",ref).decode().strip()
        try:head()
        except Exception:git("-C",path,"fetch","--no-tags","--depth=2","https://github.com/"+r+".git",ref)
        require(head()==ref,r)
        return r
    (d/"git").mkdir(exist_ok=True,parents=True)
    with ThreadPoolExecutor(5) as pool:
        for r in pool.map(get,frame.values()):print(r,flush=True)

def rebuild(d):
    frame=read("frame.json")
    packet={}
    compiled={}
    for k,p in frame.items():
        repo=p["repo"]
        file=p["file"]
        if "c" in p:
            info=git("-C",directory(d,repo),"show","-s","--format=%P%n%s",p["c"]).decode("utf8","replace").splitlines()
            require(info[0].split()[0]==p["b"] and info[1]==p["title"],"change record "+repo)
        keys=("b","c") if "c" in p else ("b",)
        raw=blobs(d,repo,[p[s]+":"+file for s in keys])
        for s in keys:
            body=functions(raw[p[s]+":"+file])[p["fn"]]
            require(body["body"]==p["parent" if s=="b" else "child"] and body["returns"]==p["returns"],repo)
            if s=="b":
                require(body["line"]==p["line"],repo)
                packet[k]=dict(source=body["code"],returns=body["returns"])
            compiled[k+s]=(p["fn"],body)
    require(sha(packet)==read("screen.json")["packet"],"view integrity")
    return packet,compiled

if __name__=="__main__":
    d=Path(sys.argv[1])
    if "--local" not in sys.argv:restore(d)
    packet,compiled=rebuild(d)
    (d/"packet.json").write_bytes(encode(packet))
    print(len(packet),"unit views;",len(compiled),"revisions pinned. Nothing executed.")
