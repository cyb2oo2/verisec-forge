"""Pinned Go function replay and literal assertion curation. No model code runs here."""
import ast
import base64
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from utils import *
from archive import git,blobs,directory

# source declaration, test file, positional Go types, table scope
LIST={
"0b4623da":("Ellipsis","string.go","string_test.go","string int",""),
"0ff57c88":("ToCamelCase","convert.go","convert_test.go","string","func TestToCamelCase("),
"692d1b89":("ToLowerCamel","camel.go","camel_test.go","string","func toLowerCamel("),
"579df9ae":("UpperCamelCase","camel.go","camel_test.go","string","func TestUpperCamelCase("),
"ea50bfdd":("UpperWord","strutil/format.go","strutil/format_test.go","string","func TestUpperWord("),
"51b988f2":("FormatBytes","progress/units.go","progress/units_test.go","int64",""),
"40bf541c":("Ordinal","ordinals.go","ordinals_test.go","int",""),
"940609b2":("Split","money.go","money_test.go","int64 int","func TestMoney_Split("),
"0f4d7952":("Pluralize","pluralize.go","flect_test.go","string","var singlePluralAssertions ="),
"172712df":("Fibonacci","mathutil/mathutil.go","mathutil/mathutil_test.go","int int int","")}
WHOLE={"ToCamelCase","ToLowerCamel","UpperCamelCase","Split","Pluralize"}

def decl(text,fn,doc=False):
    m=re.search(r"(?m)^func (?:\([^\n]+?\) )?"+fn+r"\(",text)
    require(m,fn)
    a=m.start()
    if doc:
        while a and text[text.rfind("\n",0,a-1)+1:a].startswith("//"):
            a=text.rfind("\n",0,a-1)+1
    return text[a:text.index("\n}",m.end())+2]

def snapshot(d,p,rev,k):
    fn,entry,test,types,_=LIST[k]
    files=[entry]
    if fn in WHOLE:
        files=git("-C",directory(d,p["repo"]),"ls-tree","--name-only",rev).decode().split()
        files=[f for f in files if f.endswith(".go") and not f.endswith("_test.go")]
    if fn=="UpperWord":files+=["strutil/runes.go"]
    data=blobs(d,p["repo"],[rev+":"+f for f in files+[test]])
    raw={f:data[rev+":"+f].decode("utf8").replace("\r\n","\n") for f in files}
    text=raw[entry]
    evidence=decl(text,fn,True)
    if fn=="ToLowerCamel":evidence+="\n"+decl(text,"toCamelInitCase")
    if fn=="UpperCamelCase":evidence+="\n"+decl(text,"camelCase")
    if fn=="Pluralize":evidence+="\n"+decl(text[text.index("func (i Ident)"):],fn)
    # Keep a one-line purpose and implementation. Strip documentation examples.
    evidence="\n".join(l for j,l in enumerate(evidence.splitlines()) if j==0 or not l.lstrip().startswith("//"))
    if fn in ("Ellipsis","Fibonacci","UpperWord"):
        prefix='package main\n'
        if fn=="Ellipsis":prefix+='import "strings"\n'
        if fn=="UpperWord":
            helpers="\n".join(decl(raw["strutil/runes.go"],n) for n in ("RuneIsLower","RuneIsUpper","RuneIsWord"))
            prefix+='import ("unicode";"strings")\n'+helpers+'\n'
            evidence+="\n"+helpers
        code={"unit.go":prefix+decl(text,fn)+"\n"}
    else:
        code={Path(f).name:re.sub(r"(?m)^package \w+",'package main',src) for f,src in raw.items()}
        if fn=="FormatBytes":evidence+="\n"+text[text.index("var unitScales"):].strip()
    return code,evidence,data[rev+":"+test].decode(),sha(data[rev+":"+test]),sha(raw)

Q=r'"(?:[^"\\]|\\.)*"'
def extract(k,text):
    fn,_,test,types,scope=LIST[k]
    a=text.index(scope) if scope else 0
    b=text.index("\n}",a) if scope else len(text)
    for n,l in enumerate(text[a:b].splitlines(),1+text[:a].count("\n")):
        line=l.strip()
        x=y=None
        if fn in ("ToCamelCase","UpperCamelCase"):
            m=re.fullmatch("("+Q+r"):\s*("+Q+r"),",line)
            if m:x,y=[json.loads(m[1])],json.loads(m[2])
        if fn in ("ToLowerCamel","UpperWord","Pluralize"):
            m=re.match(r"^\{("+Q+r"),\s*("+Q+r")\},",line)
            if m:x,y=[json.loads(m[1])],json.loads(m[2])
        if fn=="Split":
            m=re.fullmatch(r"\{(-?\d+), (\d+), \[\]int64\{([0-9, -]+)\}\},",line)
            if m:x,y=[int(m[1]),int(m[2])],json.loads("["+m[3]+"]")
        if fn=="Ordinal":
            m=re.search(r"Ordinal\((-?\d+)\), ("+Q+r")\}",line)
            if m:x,y=[int(m[1])],json.loads(m[2])
        if fn in ("Ellipsis","UpperWord","FormatBytes","Fibonacci"):
            m=re.search(r"(?:Eq|Equal)\((?:t, )?("+Q+r"|-?\d+), (?:strutil\.)?"+fn+r"\((.*?)\)\)",line)
            if m:x,y=json.loads("["+m[2]+"]",strict=False),json.loads(m[1])
        if x is not None:
            require(len(x)==len(types.split()),line)
            yield dict(x=x,y=y,line=n,digest=sha(line))

def tests(k,text):
    rows={}
    for v in extract(k,text):
        key=sha(v["x"])
        if key in rows:require(rows[key]["y"]==v["y"],"ambiguous example")
        rows[key]=v
    return rows

def adapter(k):
    fn,_,_,types,_=LIST[k]
    src='''package main
import ("encoding/json";"os";"encoding/base64")
func main(){
var calls [][]json.RawMessage
if json.NewDecoder(os.Stdin).Decode(&calls)!=nil {panic("invalid")}
out:=[]any{}
for _,args:=range calls {
'''
    for i,t in enumerate(types.split()):
        src+=f'var a{i} {t}\nif json.Unmarshal(args[{i}],&a{i})!=nil {{panic("type")}}\n'
    call=fn+"("+",".join("a"+str(i) for i,t in enumerate(types.split()))+")"
    if fn=="Split":
        src+='p,err:=New(a0, EUR).Split(a1);if err!=nil{panic("split")};v:=[]int64{};for _,q:=range p {v=append(v,q.amount.val)}\n'
    elif fn=="Fibonacci":src+="v:="+call+"\n"
    else:src+="v:=base64.StdEncoding.EncodeToString([]byte("+call+"))\n"
    return src+'''_=base64.StdEncoding
out=append(out,v)
}
json.NewEncoder(os.Stdout).Encode(out)
}
'''

def build(folder,k,code):
    src={**code,"driver.go":adapter(k)}
    dst=(folder/"bin"/sha(src)).resolve()
    dst.mkdir(exist_ok=True,parents=True)
    target=dst/"run.exe"
    for f,c in src.items():(dst/f).write_bytes(c.encode())
    env=dict(os.environ,GOTOOLCHAIN="local",CGO_ENABLED="0",GO111MODULE="off",GOPROXY="off",GOWORK="off")
    go=folder.parent/"go"/"bin"/"go.exe"
    if go.exists():env["GOROOT"]=str(go.resolve().parents[1])
    pr=subprocess.run([str(go.resolve()) if go.exists() else "go","build","-trimpath","-o",str(target),*sorted(src)],cwd=dst,env=env,capture_output=True,timeout=120)
    require(pr.returncode==0,pr.stderr.decode(errors="replace")[:500])
    return target

def execute(bin,k,calls):
    def once():
        env={n:v for n,v in os.environ.items() if n.upper() in ("WINDIR","SYSTEMROOT","TEMP","TMP")}
        proc=subprocess.run([str(bin)],cwd=bin.parent,env=env,input=encode(calls),capture_output=True,timeout=5)
        require(proc.returncode==0,proc.stderr.decode(errors="replace")[:260])
        vals=json.loads(proc.stdout)
        require(len(vals)==len(calls),k)
        if LIST[k][0] in ("Fibonacci","Split"):return vals
        def text(s):
            try:return base64.b64decode(s).decode("utf8")
            except UnicodeDecodeError:return {"goBytesBase64":s}
        return [text(s) for s in vals]
    v=once()
    require(once()==v,"repeat")
    return v

def curate(folder,k,p):
    out=[]
    for s in ("b","c"):
        code,evidence,text,th,ch=snapshot(folder,p,p[s],k)
        rows=tests(k,text)
        out.append((build(folder,k,code),evidence,rows,dict(test=th,package=ch,compiled=sha(code))))
    (old,view,left,lh),(new,_,right,rh)=out
    add={i:r for i,r in right.items() if i not in left}
    require(all(i in right and right[i]["y"]==r["y"] for i,r in left.items()),"changed old expectation")
    rows=[*left.values(),*add.values()]
    args=[r["x"] for r in rows]
    before=execute(old,k,args)
    after=execute(new,k,args)
    for j,r in enumerate(rows):
        r.update(before=before[j],after=after[j],origin="parent" if j<len(left) else "added")
    counts=[len(left),len(add),sum(r["before"]!=r["y"] for r in add.values()),
            sum(r["before"]!=r["y"] for r in left.values()),sum(r["after"]!=r["y"] for r in rows)]
    print(k,LIST[k][0],counts,len(view),flush=True)
    fn,entry,test,types,_=LIST[k]
    meta=dict(**p,fn=fn,entry=entry,test=test,types=types,hashes=[lh,rh],counts=counts,source_hash=sha(view))
    return dict(meta=meta,view=view,rows=rows)

def collect(d):
    frame=json.loads((d/"changes.json").read_bytes())
    def get(k):
        try:return curate(d,k,frame[k])
        except Exception as e:
            print(k,str(e),flush=True)
            return dict(reason=str(e).splitlines()[0])
    with ThreadPoolExecutor(3) as pool:return dict(zip(LIST,pool.map(get,LIST)))

if __name__=="__main__":
    d=Path(sys.argv[1])
    pending=collect(d)
    (d/"audit.json").write_bytes(encode(pending))
