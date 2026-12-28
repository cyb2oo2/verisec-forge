"""Separate external evidence audit. Only timestamps and body hashes are published."""
import datetime as dt
import subprocess
import json
from pathlib import Path
from common import sha,save,read,ROOT,require,encode
from mine import run,repo
from archive import CASES

REPORTS={"color-convert":73,"decamelize":48,"indent-string":24,"pretty-ms":52}


def instant(t):
    return dt.datetime.fromisoformat(t.replace("Z","+00:00")).timestamp()


def earlier(folder,k):
    p=CASES[k]
    return min(map(int,run("-C",repo(folder,p["repo"]),"log","-1","--format=%at %ct",p["change"]).decode().split()))


def fetch(folder,k):
    cutoff=earlier(folder,k)
    output=folder/("issues-"+k+".json")
    if output.exists():
        return json.loads(output.read_bytes())
    name,project=CASES[k]["repo"].split("/")
    cursor="null"
    kept=[]
    while True:
        query=('query {repository(owner:'+json.dumps(name)+',name:'+json.dumps(project)+')'
          '{issues(first:70,orderBy:{field:CREATED_AT,direction:ASC},after:'+cursor+')'
          '{nodes{number createdAt lastEditedAt body} pageInfo{hasNextPage endCursor}}}}')
        cmd=subprocess.run(["gh","api","graphql","-f","query="+query],capture_output=True,timeout=65,check=True)
        r=json.loads(cmd.stdout)["data"]["repository"]["issues"]
        kept.extend(v for v in r["nodes"] if instant(v['createdAt'])<cutoff)
        if not r["pageInfo"]["hasNextPage"] or instant(r["nodes"][-1]["createdAt"])>=cutoff:break
        cursor=json.dumps(r["pageInfo"]["endCursor"])
    output.write_bytes(encode(kept))
    return kept


def audit(folder,record=False):
    out={}
    for k in read("pairs.json"):
        cutoff=earlier(folder,k)
        rows=fetch(folder,k)
        docs={}
        for r in rows:
            require(instant(r["createdAt"])<cutoff,k)
            allowed=r["lastEditedAt"] is None or instant(r["lastEditedAt"])<cutoff
            docs[str(r["number"])]=dict(created=r["createdAt"],edited=r["lastEditedAt"],eligible=allowed,digest=sha(r["body"]))
        out[k]=dict(cutoff=cutoff,records=docs)
        print(k,len(rows),sum(r["eligible"] for r in docs.values()),flush=True)
    if record:
        require(not (ROOT/"tracker.json").exists(),"no overwrite")
        save("tracker.json",out)
    else:
        require(out==read("tracker.json"),"issue metadata changed, compare pinned digests")


if __name__=="__main__":
    import sys
    audit(Path(sys.argv[1]),"--record" in sys.argv)
