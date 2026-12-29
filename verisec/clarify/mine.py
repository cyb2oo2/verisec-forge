"""Read-only, bounded archive screen. Export only input statistics and source commitments."""
from concurrent.futures import ThreadPoolExecutor
import re
import sys
from utils import Path,sha,encode,json,require
from collect import directory,git
from extract import groups

SKIP=re.compile(r"(?i)secur|malici|prototype|inject|explo[iy]|pollut|unsafe|redos|denial|infinite|vuln|overflow|bomb|dos\b|timeout|crash|exhaust|unsafe|attack|performance|revert|merge|malform|slow|pathological")
TEST=re.compile(r"(?i)(^|[/._-])(test[s]?|spec[s]?|__tests__)([/._-]|$)")
SRC=re.compile(r"(?i)build|browser|bundle|config|examples?|rollup|gulp|grunt|\.min\.|demo|index\.d\.|fixtures?|/dist/|scripts?/|^dist/|benchmark|polyfill")
FIX=re.compile(r"(?i)\bfix|correct|bug\b|wrong|proper|honou?r|regression|incorrect|should|preserve|accurate|improve|mistake|respect|typo|handle|rounding|edge case")


def blobs(folder,repo,patterns):
    files=list(dict.fromkeys(patterns))
    if not files:return {}
    buf=git("-C",directory(folder,repo),"cat-file","--batch",input=("\n".join(files)+"\n").encode())
    out={}
    i=0
    for k in files:
        a=buf.index(b"\n",i)
        h=buf[i:a]
        i=a+1
        if h.endswith(b" missing"):continue
        obj,typ,n=h.split()
        require(typ==b"blob",k)
        n=int(n)
        out[k]=buf[i:i+n]
        i+=n+1
    require(i==len(buf),repo)
    return out


def raw_changes(folder,r,tip):
    data=git("-C",directory(folder,r),"log","-100","--no-merges","--format=%x1e%H %P %s",
             "--name-status","--no-renames",tip)
    for entry in data.decode("utf8","replace").split("\x1e")[1:]:
        lines=entry.splitlines()
        fields=lines[0].split(" ",2)
        if len(fields)!=3 or len(fields[1])!=40 or SKIP.search(fields[2]):continue
        paths=[s[2:] for s in lines[1:] if re.fullmatch(r"M\t[\w@/.$-]{1,140}\.(?:[mc]?js|ts)",s)]
        code=[f for f in paths if not TEST.search(f) and not SRC.search(f)]
        tests=[f for f in paths if TEST.search(f) and not SRC.search(f)]
        if 1<=len(code)<=3 and 1<=len(tests)<=3:
            for t in tests:
                yield dict(repo=r,base=fields[1],change=fields[0],unit=code,test=t,
                           flagged=bool(FIX.search(fields[2])),title=sha(fields[2]))


def records(folder,r,tip):
    pairs=list(raw_changes(folder,r,tip))[:36]
    tests=blobs(folder,r,(p[t]+":"+p["test"] for p in pairs for t in ("base","change")))
    parsed={f:groups(z) for f,z in tests.items() if len(z)<=115000}
    result=[]
    for p in pairs:
        old,new=(parsed.get(p[t]+":"+p["test"],{}) for t in ("base","change"))
        for fn in sorted(set(old)&set(new)):
            left,right=old[fn],new[fn]
            shared=[i for i in left if i in right and sha(left[i]["y"])==sha(right[i]["y"])]
            fresh=[i for i in right if i not in left]
            if not fresh or len(shared)<2 or len(shared)+len(fresh)<6:continue
            result.append(dict(**p,fn=fn,shared=len(shared),fresh=len(fresh),old=len(left),
                               ids=sha([left,right])))
    return result


def screen(entry):
    r,tip=entry
    if not tip:return {"status":"missing"}
    try:
        return {"hits":records(FOLDER,r,tip)}
    except Exception as exc:
        return {"error":type(exc).__name__}


if __name__=="__main__":
    FOLDER=Path(sys.argv[1])
    tips=json.loads((FOLDER/"tips.json").read_bytes())
    with ThreadPoolExecutor(6) as pool:
        out=dict(zip(tips,pool.map(screen,tips.items())))
    (FOLDER/"screen.json").write_bytes(encode(out))
    print(len(out),sum(bool(d.get("hits")) for d in out.values()),sum(len(d.get("hits",[])) for d in out.values()),sum("error" in d for d in out.values()))
