"""Join only after the forecasts commitment. Independent, direct Go replay plus clock data."""
from time import perf_counter
import os
import shutil
import subprocess
import sys
from policy import *
from restore import rebuild
from native import measure

def direct(d,key,fn,body,inputs):
    # A separate executable per upstream declaration closure. No instrumentation or name rewriting.
    f=fn+"(items)"
    call="return "+f if body["returns"] else f+"\nreturn items"
    src="""package main
import ("encoding/json"; "os")
%s

func inspect999(items []int) []int {
%s
}
func main(){
var rows [][]int
if json.NewDecoder(os.Stdin).Decode(&rows)!=nil {panic("input")}
out:=make([][]int,len(rows))
for i, xs:=range rows {
  out[i]=inspect999(xs)
}
json.NewEncoder(os.Stdout).Encode(out)
}
"""%(body["code"],call)
    wd=(d/"direct"/key).resolve()
    wd.mkdir(exist_ok=True,parents=True)
    (wd/"unit.go").write_bytes(src.encode())
    go=Path(os.environ.get("SEEK_GO",shutil.which("go") or "outputs/revise_v1/go/bin/go.exe")).resolve()
    env=dict(os.environ,GOTOOLCHAIN="local",CGO_ENABLED="0",GO111MODULE="off",GOPROXY="off",GOWORK="off",GOROOT=str(go.parents[1]))
    exe=wd/"replay.exe"
    subprocess.run([str(go),"build","-trimpath","-o",str(exe),"unit.go"],cwd=wd,env=env,timeout=60,check=True,capture_output=True)
    only={n:v for n,v in os.environ.items() if n.upper() in ("WINDIR","SYSTEMROOT","TMP","TEMP")}
    only.update(GOMEMLIMIT="128MiB",GOMAXPROCS="1")
    start=perf_counter()
    out=subprocess.run([str(exe)],input=encode(inputs),cwd=wd,capture_output=True,timeout=5,env=only,check=True)
    elapsed=perf_counter()-start
    return json.loads(out.stdout),elapsed

def replay(d):
    check("protocol")
    check("forecasts")
    packets,units=rebuild(d)
    frame=read("frame.json")
    t=perf_counter()
    native=measure(d,units)
    timing=dict(native=perf_counter()-t,direct={},static={})
    parent={k:native[k+"b"] for k in frame}
    history={k:[native[k+"b"],native[k+"c"]] for k,v in frame.items() if "c" in v}
    require(sha(history)==read("screen.json")["past"],"historical outcomes")
    for k,(fn,b) in units.items():
        z=native[k]
        if not isinstance(z,list) or None in z:
            require(frame[k[:-1]]["role"]=="current","unexpected exception")
            continue
        out,timing["direct"][k]=direct(d,k,fn,b,DOMAIN)
        require(encode(out)==encode(z),"direct check "+k)
    # Timings are for standalone rule-based selection together on CPU.
    features.cache_clear()
    diversity.cache_clear()
    for k in sorted(packets):
        t=perf_counter()
        z=fixed(k,packets[k])
        timing["static"][k]=perf_counter()-t
        require(all(len(set(map(tuple,x)))==4 for x in z.values()),"static duplicates")
    return parent,history,timing

if __name__=="__main__":
    d=Path(sys.argv[1])
    par,h,t=replay(d)
    if "--check" in sys.argv:
        require(par==read("returns.json") and h==read("pairs.json"),"native drift")
    else:
        require(not (ROOT/"returns.json").exists(),"locked")
        save("returns.json",par,True)
        save("pairs.json",h,True)
        save("execution.json",t)
    print(len(par),"projects,",len(h),"historical transitions,",len(t["direct"]),"independent uninstrumented replay(s)")
