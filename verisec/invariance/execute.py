"""Independent native executions of original and normalized Go declarations."""
from sample import *
import os
import shutil
import subprocess
import time

MAIN = r'''
type row999 struct { X []int; T int }
func main(){
 var tests []row999
 if json.NewDecoder(os.Stdin).Decode(&tests)!=nil {panic("decode")}
 out:=make([]int,len(tests))
 for i,r:=range tests {
   xs:=append([]int(nil),r.X...)
   out[i]=CALL999
   for j,x:=range xs { if x!=r.X[j]{panic("mutation")} }
 }
 json.NewEncoder(os.Stdout).Encode(out)
}
'''


def launch(d, item, view):
    m = item["meta"]
    text = item[view]
    require(sha(text) == m[view+"_hash"], "declaration changed")
    call = "lookup(xs,r.T)" if view == "view" else m["fn"] + ("(r.T,xs)" if m["reverse"] else "(xs,r.T)")
    driver = 'package main\nimport ("encoding/json"; "os")\n' + text + "\n" + MAIN.replace("CALL999", call)
    dest = (d / "native" / sha(driver)).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    (dest/"unit.go").write_bytes(driver.encode())
    go = Path(os.environ.get("SEEK_GO", shutil.which("go") or "outputs/revise_v1/go/bin/go.exe")).resolve()
    env = dict(os.environ, GOTOOLCHAIN="local", CGO_ENABLED="0", GO111MODULE="off",
               GOPROXY="off", GOWORK="off", GOROOT=str(go.parents[1]))
    exe = dest / "check.exe"
    p = subprocess.run([str(go), "build", "-trimpath", "-o", str(exe), "unit.go"],
                       cwd=dest, env=env, capture_output=True, timeout=60)
    if p.returncode:
        return "compile"
    only = {n:v for n,v in os.environ.items() if n.upper() in ("WINDIR","SYSTEMROOT","TMP","TEMP")}
    only.update(GOMEMLIMIT="96MiB", GOMAXPROCS="1")
    values = [dict(X=x,T=t) for x,t in PANEL]
    if view == "view":
        values.reverse()
    try:
        start = time.perf_counter()
        test = subprocess.run([str(exe)], input=encode(values), cwd=dest, env=only,
                              capture_output=True, timeout=3)
        elapsed = time.perf_counter() - start
    except subprocess.TimeoutExpired:
        return "timeout"
    if test.returncode:
        return "changed input" if b"mutation" in test.stderr else "runtime"
    row = json.loads(test.stdout)
    return (row if view=="original" else row[::-1], elapsed)


def run(d, pool):
    evidence, times = {}, {}
    for index, (k, obj) in enumerate(sorted(pool.items())):
        a = launch(d, obj, "original")
        if isinstance(a, str):
            evidence[k] = a
            continue
        b = launch(d, obj, "view")
        if isinstance(b, str):
            evidence[k] = "view " + b
            continue
        times[k] = [a[1], b[1]]
        evidence[k] = a[0] if a[0] == b[0] else "mismatch"
        if index % 15 == 0:
            print(index, len(pool), flush=True)
    return evidence, times


def frame(d):
    from fetch import sources
    u = read(d/"pool.json")
    meta = {k:v["meta"] for k,v in u.items()}
    start = time.perf_counter()
    returns, timing = run(d, u)
    pairs = pairing(meta, returns)
    keys = {k for p in pairs for k in p["units"]}
    packet = {k:u[k]["view"] for k in sorted(keys)}
    obj = dict(primary=read(d/"tips.json"), extra=read(d/"extra.json"),
               candidates=meta, pairs=pairs, panel=sha(PANEL), packet=sha(packet))
    require(set(sources()) == set(obj["primary"]) and set(sources("supplement.txt")) == set(obj["extra"]), "sources")
    save("frame.json", obj)
    save("returns.json", returns, True)
    save("native.json", dict(seconds=time.perf_counter()-start, timings=timing))
    save(d/"packet.json", packet)
    print("Extracted", len(u), "valid", sum(map(valid_answers, returns.values())), "pairs", len(pairs))


if __name__ == "__main__":
    frame(Path(sys.argv[1]).resolve())
