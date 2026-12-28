"""Fetch pinned source tarballs, without installation hooks or package installation."""
import argparse
from pathlib import Path
from common import sha,save,read,require,ROOT
import tarfile
import io
import base64
from hashlib import sha512
VERSIONS={"color-name":"1.1.4","color-convert":"0.2.1","decamelize":"6.0.1","parse-ms":"2.1.0"}


def sources(folder,record=False):
    metadata={} if record else read("dependencies.json")
    out={}
    for name,v in VERSIONS.items():
        if record:
            import requests
            req=requests.get("https://registry.npmjs.org/"+name+"/"+v,timeout=35)
            req.raise_for_status()
            d=req.json()["dist"]
            metadata[name]=dict(url=d["tarball"],integrity=d["integrity"],version=v)
        m=metadata[name]
        path=folder/(name+"-"+v+".tgz")
        require(m["url"]==f"https://registry.npmjs.org/{name}/-/{name}-{v}.tgz",name)
        if not path.exists():
            import requests
            r=requests.get(m['url'],timeout=40)
            r.raise_for_status()
            path.write_bytes(r.content)
        raw=path.read_bytes()
        require("sha512-"+base64.b64encode(sha512(raw).digest()).decode()==m["integrity"],name)
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            out[name]={f.name.split("/",1)[1]:t.extractfile(f).read().decode() for f in t
                      if f.isfile() and f.name.endswith((".js",".json")) and "/" in f.name}
    if record:
        require(not (ROOT/"dependencies.json").exists(),"no overwrite")
        save("dependencies.json",metadata)
    return out


if __name__=="__main__":
    import sys
    d=sources(Path(sys.argv[1]),"--record" in sys.argv)
    print({n:list(p)[:10] for n,p in d.items()})
