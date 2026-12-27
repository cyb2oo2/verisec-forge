"""Rebuild the pinned function pairs. Download outside the repository, never import a project."""
import argparse
import hashlib
from pathlib import Path
import re
import time
from core import read,digest,write,check
from design import CASES

def blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()

def patch(before,diff):
    a,b=re.search(r"(?m)^index ([0-9a-f]+)\.\.([0-9a-f]+)",diff).groups()
    if not blob(before).startswith(a):
        raise ValueError("wrong base")
    lines=before.decode().splitlines(True)
    hunks=list(re.finditer(r"(?m)^@@ -(\d+),?(\d*) \+\d+,?\d* @@[^\n]*\n",diff))
    for i in reversed(range(len(hunks))):
        h=hunks[i]
        end=hunks[i+1].start() if i+1<len(hunks) else len(diff)
        body=diff[h.end():end].splitlines(True)
        old=[l[1:] for l in body if l[0] in " -"]
        new=[l[1:] for l in body if l[0] in " +"]
        start=int(h[1])-1
        if lines[start:start+len(old)]!=old:
            raise ValueError("bad context")
        lines[start:start+len(old)]=new
    after="".join(lines).encode()
    if not blob(after).startswith(b):
        raise ValueError("wrong revision")
    return after

def ensure(p,url,sha,fetch):
    if fetch and not p.exists():
        import requests
        for i in range(5):
            try:
                result=requests.get(url,timeout=100)
                result.raise_for_status()
                if digest(result.content)!=sha:
                    raise ValueError("checksum "+url)
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(result.content)
                break
            except requests.RequestException:
                if i==4:
                    raise
                time.sleep(2**i)
    if digest(p.read_bytes())!=sha:
        raise ValueError(str(p))

def assemble(cache,shards,fetch=False):
    import pyarrow.parquet as pq
    check("protocol.lock.json")
    origin=read("origins.json")
    projects=origin["projects"]
    if list(projects)!=list(CASES):
        raise ValueError("cases")
    table={}
    for name,sha in origin["shards"].items():
        p=shards/name
        ensure(p,f"https://huggingface.co/datasets/{origin['dataset']}/resolve/{origin['revision']}/data/{name}",sha,fetch)
        pos=0
        wanted={v["row1"] for v in projects.values() if v["source"]==name}
        for batch in pq.ParquetFile(p).iter_batches(batch_size=256,columns=[
            "repo","instance_id","base_commit","patch","test_patch","FAIL_TO_PASS"]):
            for i in wanted:
                if pos<i<=pos+batch.num_rows:
                    table[name,i]=batch.slice(i-pos-1,1).to_pylist()[0]
            pos+=batch.num_rows
    project_ids=set()
    prior=set(read("excluded.json"))
    checked=[]
    for k,v in projects.items():
        row=table[v["source"],v["row1"]]
        for f,g in [("repo","repo"),("instance_id","instance"),("base_commit","base"),("FAIL_TO_PASS","fail_to_pass")]:
            if row[f]!=v[g]:
                raise ValueError(k)
        norm=re.sub("[^a-z0-9]","",v["repo"].split("/")[-1].lower())
        if norm!=v["normalized"] or digest(norm.encode()) in prior or norm in project_ids:
            raise ValueError("overlap")
        project_ids.add(norm)
        for j,f in enumerate(v["files"]):
            name=f["path"]
            url=f"https://raw.githubusercontent.com/{v['repo']}/{v['base']}/{name}"
            q=cache/k/"base"/name
            ensure(q,url,f["base_sha256"],fetch)
            before=q.read_bytes()
            diff,=[b for b in row[f["patch"]].split("diff --git ")[1:] if b.startswith("a/"+name+" ")]
            after=patch(before,diff)
            if digest(after)!=f["patched_sha256"]:
                raise ValueError("patched file")
            fixed=cache/k/"fixed"/name
            fixed.parent.mkdir(parents=True,exist_ok=True)
            fixed.write_bytes(after)
            for card,(slot,first,last,_) in CASES[k][2].items():
                if slot!=j:
                    continue
                lines=before.splitlines(True)
                if not 1<=first<=last<=len(lines):
                    raise ValueError("span")
                checked.append(dict(case=k,card=card,span_sha256=digest(b"".join(lines[first-1:last])),
                    link=f"https://github.com/{v['repo']}/blob/{v['base']}/{name}#L{first}-L{last}"))
    return dict(projects=len(project_ids),prior_aliases=len(prior),files=sum(len(v["files"]) for v in projects.values()),
                spans=checked)

if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("cache",type=Path)
    a.add_argument("--shards",type=Path)
    a.add_argument("--fetch",action="store_true")
    args=a.parse_args()
    report=assemble(args.cache,args.shards or args.cache/"shards",args.fetch)
    write(args.cache.resolve()/"audit.json",report)
    print(report["projects"],report["files"],len(report["spans"]))
