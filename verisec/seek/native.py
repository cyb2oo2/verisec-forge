"""Compile only isolated arithmetic Go declarations. No generated model logic in Go."""
from domain import *
import os
import shutil
import subprocess
from time import perf_counter
from mine import ts,LANG,nodes

def instrument(code,prefix):
    raw=("package main\n"+code).encode()
    tree=ts.Parser(LANG).parse(raw)
    require(not tree.root_node.has_error,"syntax")
    require(all(n.type in ("package_clause","function_declaration") for n in tree.root_node.named_children),"declaration")
    names={n.child_by_field_name("name").text for n in tree.root_node.named_children[1:]}
    changes=[]
    for n in nodes(tree.root_node):
        if n.type=="identifier" and n.text in names:
            changes.append((n.start_byte,n.end_byte,prefix.encode()+n.text))
        if n.type=="block":
            changes.append((n.start_byte+1,n.start_byte+1,b" budget999(); "))
    for i,j,s in sorted(changes,reverse=True):raw=raw[:i]+s+raw[j:]
    return raw.decode().split("\n",1)[1]

DRIVER="""package main
import ("encoding/json";"os";"runtime/debug")
var left999 int
func budget999() {left999--; if left999<0 {panic("budget")}}
func one999(idx int, a []int) (y []int) {
defer func(){if recover()!=nil {y=nil}}()
left999=4096
switch idx {
%s
}
return nil
}
func main(){
debug.SetMaxStack(1<<20)
var rows [][]int
if json.NewDecoder(os.Stdin).Decode(&rows)!=nil {panic("decode")}
result:=make([][][]int,%d)
for j:=range result {
 for _,x:=range rows {
    a:=make([]int,len(x));copy(a,x)
    result[j]=append(result[j],one999(j,a))
 }
}
json.NewEncoder(os.Stdout).Encode(result)
}
"""

def batch(folder,units,rows):
    blocks=[]
    choices=[]
    for j,(fn,info) in enumerate(units):
        prefix=f"f{j}_"
        blocks.append(instrument(info["code"],prefix))
        call=prefix+fn+"(a)"
        choices.append("case "+str(j)+": "+("return "+call if info["returns"] else call+";return a"))
    code=(DRIVER%("\n".join(choices),len(units))+"\n\n"+"\n\n".join(blocks)).encode()
    tmp=(folder/"native"/sha(code)).resolve()
    tmp.mkdir(exist_ok=True,parents=True)
    exe=tmp/"sort.exe"
    path=Path(os.environ.get("SEEK_GO",shutil.which("go") or "outputs/revise_v1/go/bin/go.exe")).resolve()
    env=dict(os.environ,GOTOOLCHAIN="local",CGO_ENABLED="0",GO111MODULE="off",GOPROXY="off",GOWORK="off",GOROOT=str(path.parents[1]))
    (tmp/"runner.go").write_bytes(code)
    result=subprocess.run([str(path),"build","-trimpath","-o",str(exe),"runner.go"],cwd=tmp,env=env,timeout=90,capture_output=True)
    if result.returncode:raise ValueError("compile")
    only={n:v for n,v in os.environ.items() if n.upper() in ("WINDIR","SYSTEMROOT","TMP","TEMP")}
    only.update(GOMEMLIMIT="128MiB",GOMAXPROCS="1")
    def run():
        p=subprocess.run([str(exe)],input=encode(rows),env=only,cwd=tmp,capture_output=True,timeout=5)
        require(p.returncode==0,"worker")
        v=json.loads(p.stdout)
        require(len(v)==len(units) and all(len(z)==len(rows) for z in v),"rows")
        return v
    a=run()
    require(a==run(),"repeat")
    return a

def measure(d,units,rows=DOMAIN):
    outcomes={}
    def go(ids):
        try:
            z=batch(d,[units[i] for i in ids],rows)
            outcomes.update(zip(ids,z))
        except (subprocess.TimeoutExpired,ValueError) as e:
            if len(ids)==1:
                outcomes[ids[0]]=str(e)[:32]
                return
            go(ids[:len(ids)//2])
            go(ids[len(ids)//2:])
    keys=sorted(units)
    for n in range(0,len(keys),32):go(keys[n:n+32])
    return outcomes

def errors(rows):
    if not isinstance(rows,list):return None
    if any(y is None for y in rows):return None
    return [j for j,(x,y) in enumerate(zip(DOMAIN,rows,strict=True)) if not valid(x,y)]

def fetch(pairs,keys):
    return {p[k]["body"]:(p["fn"],p[k]) for p in pairs for k in keys}

def historical(d):
    a=json.loads((d/"scan.json").read_bytes())
    pairs=[p for z in a.values() if not z["forward"] for p in z["items"]]
    assert not any("new" in p for z in a.values() if z["forward"] for p in z["items"])
    units=fetch(pairs,("old","new"))
    result=measure(d,units)
    (d/"past.json").write_bytes(encode(result))
    print(len(pairs),len(result),sum(errors(v)!=None for v in result.values()))
    for p in pairs:
        z,w=[errors(result[p[s]["body"]]) for s in ("old","new")]
        if z and w==[]:print(p["repo"],p["fn"],len(z),p["repair"])
if __name__=="__main__":
    import sys
    historical(Path(sys.argv[1]))
