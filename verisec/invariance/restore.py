"""Rebuild pinned Go views, original declarations and prompts without selecting new targets."""
from concurrent.futures import ThreadPoolExecutor
import re
from tasks import compile_tasks, packet
from sample import *
from extract import directory, git, blobs, declarations


def fetch(d, frame):
    def pin(key):
        unit = frame["candidates"][key]
        r, rev = unit["repo"], unit["rev"]
        require(re.fullmatch(r"[\w.-]+/[\w.-]+",r) and re.fullmatch("[0-9a-f]{40}",rev), "pin")
        path = directory(d,r)
        if not path.exists():
            git("init","--bare",path)
        try:
            git("-C",path,"cat-file","-e",rev+"^{commit}")
        except Exception:
            git("-C",path,"fetch","--no-tags","--depth=1","https://github.com/"+r+".git",rev)
        spec = rev+":"+unit["file"]
        raw = blobs(d,r,[spec])[spec]
        keep = []
        for meta,orig,view in declarations(raw):
            meta.update(repo=r,rev=rev,file=unit["file"])
            if meta==unit:
                keep.append(dict(meta=meta,original=orig,view=view))
        require(len(keep)==1 and sha(unit)[:12]==key, "rebuild "+r)
        return key,keep[0]
    wanted = [key for p in frame["pairs"] for key in p["units"]]
    (d/"git").mkdir(exist_ok=True, parents=True)
    with ThreadPoolExecutor(6) as pool:
        return dict(pool.map(pin,wanted))


def keep(d, name, obj):
    p = d/name
    if p.exists():
        require(read(p)==obj,name+" mismatch")
    else:
        save(p,obj,True)


def replay(d,execute=False):
    check("protocol")
    frame = read("frame.json")
    units = fetch(d,frame)
    keep(d,"packet.json",{k:v["view"] for k,v in units.items()})
    views = packet(d)
    prompts, catalog = compile_tasks(d)
    require(catalog==read("catalog.json") and sha(prompts)==read("packet.lock.json")["prompts"],"prompts")
    keep(d,"prompts.json",prompts)
    print(len(views),"source views and",sum(map(len,prompts.values())),"exact prompts verified",flush=True)
    if execute:
        from execute import run
        result,_ = run(d,units)
        expected = read("returns.json")
        require(all(result[k]==expected[k] and valid_answers(result[k]) for k in units),"returns")
        print(len(units)*len(PANEL)*2,"selected original and normalized calls verified")


if __name__=="__main__":
    replay(Path(sys.argv[1]).resolve(),"--execute" in sys.argv)
