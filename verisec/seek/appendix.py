"""After unblinding, run individual upstream Test functions against both body revisions.
Also diagnose the single scope failure without changing the frozen panel.
"""
from evaluate import direct
from restore import *
import subprocess
import os
import shutil

def selected(text,fn):
    def unit(name):
        # These particular functions were reviewed up to their final unindented brace.
        pat=r"^func "+name+r"\([^\n]*\{.*?^}"
        found=re.findall(pat,text,flags=re.S|re.M)
        require(len(found)==1,name)
        return found[0]
    helpers={"HeapSort":"is_sorted","BubbleSort":"isSorted"}
    parts=[unit("Test"+fn)]
    if fn in helpers:parts.append(unit(helpers[fn]))
    return "\n".join(parts)

def test(d,go,body,fn,code):
    d.mkdir(parents=True,exist_ok=True)
    (d/"sort.go").write_bytes(("package sample\n"+body).encode())
    (d/"sort_test.go").write_bytes(('package sample\nimport "testing"\n'+code).encode())
    env=dict(os.environ,GOTOOLCHAIN="local",CGO_ENABLED="0",GO111MODULE="off",GOPROXY="off",
             GOWORK="off",GOROOT=str(go.parents[1]))
    proc=subprocess.run([str(go),"test","-count=1","-v","-timeout=5s","-run","^Test"+fn+"$",
                        "sort.go","sort_test.go"],cwd=d,env=env,capture_output=True,timeout=90)
    key=b"--- "+(b"PASS" if not proc.returncode else b"FAIL")+b": Test"+fn.encode()+b" "
    require(proc.returncode in (0,1) and key in proc.stdout and b"panic:" not in proc.stdout,
            str(proc.stderr[:260]))
    return not proc.returncode

def supplemental(d):
    check("forecasts")
    check("protocol")
    go=Path(os.environ.get("SEEK_GO",shutil.which("go") or "outputs/revise_v1/go/bin/go.exe")).resolve()
    _,units=rebuild(d)
    a={}
    for k,p in read("frame.json").items():
        if p["role"]!="message fix":continue
        fn=p["fn"]
        path=p["file"].replace(".go","_test.go").replace("heap_sort_test","sort_test")
        forms=[p[z]+":"+path for z in "bc"]
        src=blobs(d,p["repo"],forms)
        rows={}
        for order,s in zip(forms,"bc"):
            text=src[order].decode()
            code=selected(text,fn)
            # Only the reviewed test declarations and the normal comparison helper.
            require(sha(code) in REVIEWED,"reviewed tests only")
            results={v:test(d/"authors"/k/(s+v),go,units[k+v][1]["code"],fn,code) for v in "bc"}
            row=dict(blob=sha(src[order]),declarations=sha(code),
                     line=text[:text.index("func Test"+fn+"(")].count("\n")+1,passes=results)
            rows[s]=row
        a[k]=dict(file=path,tests=rows)
        print(p["repo"],[r["passes"] for r in rows.values()],flush=True)
    k="8eb6b790a0b2"
    p=read("frame.json")[k]
    require(read("returns.json")[k]=="compile","unexpected exclusion")
    ref=p["b"]+":"+p["file"]
    raw=blobs(d,p["repo"],[ref])[ref].decode()
    decls="var arr = []int{20, 43, 52, -1, 43, 29, 34}\nvar s = make([]int, len(arr)/2+1)"
    require(decls in raw,"unseen scratch storage")
    name,body=units[k+"b"]
    fixed=dict(body,code=decls+"\n"+body["code"])
    first,_=direct(d,"supplement",name,fixed,DOMAIN)
    second,_=direct(d,"supplement",name,fixed,DOMAIN[::-1])
    require(first==second[::-1],"order dependence")
    failures=[i for i,x in enumerate(DOMAIN) if first[i]!=sorted(x)]
    print("Restored package storage, disagreements",len(failures))
    return dict(tests=a,excluded=dict(case=k,declarations=sha(decls),returns=sha(first),failures=failures))

REVIEWED={
    "cc86a65d2c77a0c48cc63107a0f6110fee14f03be3c593f9023a4a827fd26de1",
    "ff06e6933426915bdcdc8d01656851a98c406159bf79ad12c4964cc569ae9564",
    "77e2ce027a4540e22b444bfd4e132bd3542470ec0783d519ba51d66bed06b415",
    "06fad2b3c6e49a97b9d292ec24e55abfd4827d152889dcdeaf63ecaa613359f2",
    "8178ea1a7c44800fa15b3312fbec85d97928cb69e8f93fce7c1adb055d5425aa",
    "9728c1a4cf9880bab6a025499d08bd0461c905af4e36f0720324944e76858d91",
}

if __name__=="__main__":
    result=supplemental(Path(sys.argv[1]))
    if "--check" in sys.argv:require(result==read("appendix.json"),"author test replay")
    else:
        require(not (ROOT/"appendix.json").exists(),"existing record")
        save("appendix.json",result)
