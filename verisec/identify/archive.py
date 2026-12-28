"""Byte-exact inventory of every tracked parent file. Only historical records are indexed."""
from pathlib import Path
from mine import run,repo
from common import sha,read,save,require,ROOT
import re
import argparse
CASES=read("cases.json")


def category(name,b):
    s=name.lower()
    if b'\0' in b or s.endswith(('.png','.jpg','.gif','.ttf')):return "binary"
    if s.endswith('.d.ts') and '.test-' not in s:return 'declaration'
    if re.search(r'(tests?/|tests?\.|test-|\.test\.|\.spec\.|\.snap$)',s):return "test"
    if s.endswith(('.md','.markdown','.rst','.txt')) or 'readme' in s:return 'documentation'
    if s.endswith(('.ts','.js','.mjs','.cjs')):return "source"
    if s.endswith(('package.json','changelog','history')):return 'metadata'
    return "other"


def snapshot(folder,k,after=False):
    from subprocess import run as call
    p=CASES[k]
    directory=repo(folder,p["repo"])
    revision=p["change" if after else "base"]
    if not directory.exists():
        directory.parent.mkdir(exist_ok=True,parents=True)
        run("clone","--quiet","--bare","--no-tags","--single-branch",f"https://github.com/{p['repo']}.git",directory)
    if after:
        require(run("-C",directory,"rev-parse",revision+"^").decode().strip()==p["base"],k)
    lines=run("-C",directory,"ls-tree","-rz",revision).split(b"\0")[:-1]
    blobs={}
    for line in lines:
        ids,file=line.decode().split("\t",1)
        _,kind,oid=ids.split()
        require(kind=='blob' and not file.startswith("/") and ".." not in Path(file).parts,k)
        blobs[file]=oid
    raw=call(["git","-C",str(directory),"cat-file","--batch"],input="".join(s+"\n" for s in blobs.values()).encode(),stdout=-1,check=True).stdout
    off=0
    result={}
    for f,oid in blobs.items():
        end=raw.index(b"\n",off)
        ident,kind,n=raw[off:end].decode().split()
        require(ident==oid and kind=='blob',f)
        off=end+1
        b=raw[off:off+int(n)]
        off+=len(b)+1
        result[f]=b
    require(off==len(raw),k)
    return result


def manifest(data):
    return {path:dict(kind=category(path,b),bytes=len(b),lines=len(b.splitlines()),digest=sha(b)) for path,b in data.items()}


def corpus(folder):
    for k,p in CASES.items():
        base=snapshot(folder,k)
        require(manifest(base)==read("inventory.json")[k],k)
        yield k,{f:v.decode("utf-8-sig","replace").splitlines() for f,v in base.items() if category(f,v)!="binary"}


def windows(k,files):
    # Index tests, manuals, declarations, package descriptions and source comments.
    # Exclude bodies as an authority for their own intended behavior.
    registry=read("inventory.json")[k]
    rows={}
    for f,lines in files.items():
        kind=registry[f]["kind"]
        if kind in ("other","binary"):continue
        if kind=="source":
            mask=[]
            comment=False
            for l in lines:
                mask.append(comment or l.strip().startswith(("//","/*")))
                comment=(comment or l.strip().startswith("/*")) and "*/" not in l
        elif kind=="metadata":
            mask=['"description"' in l or '"keywords"' in l for l in lines]
        else:
            mask=[True]*len(lines)
        # Deterministic, disjoint 6-line records. Keep actual line coordinates.
        for start in range(0,len(lines),6):
            kept=[(i+1,lines[i]) for i in range(start,min(start+6,len(lines))) if mask[i] and lines[i].strip()]
            if not kept:continue
            text="\n".join(s.strip() for _,s in kept)
            if not re.search(r'[a-zA-Z0-9]',text):continue
            rid=f+"@"+str(start//6+1)
            rows[rid]=dict(path=f,lines=[i for i,_ in kept],kind=kind,text=text[:1152],cut=len(text)>1152)
    return rows


def collect(folder,record):
    if record:
        require(not (ROOT/"inventory.json").exists(),"no overwrite")
        save("inventory.json",{k:manifest(snapshot(folder,k)) for k in CASES})
    catalog={}
    for k,files in corpus(folder):
        rows=windows(k,files)
        catalog[k]={q:dict(path=v['path'],lines=v['lines'],kind=v['kind'],cut=v["cut"],digest=sha(v['text'])) for q,v in rows.items()}
    if record:save("catalog.json",catalog)
    require(catalog==read('catalog.json'),"catalog")
    print(len(CASES), "parents",sum(map(len,read("inventory.json").values())),"members", sum(map(len,catalog.values())),"records")


if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("folder",type=Path)
    a.add_argument("--record",action="store_true")
    args=a.parse_args()
    collect(args.folder,args.record)
