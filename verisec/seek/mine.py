"""Read pinned bare repos. Use only plain Go sorting declarations with integer slices."""
import sys
import subprocess
import tree_sitter as ts
import tree_sitter_go as go
from concurrent.futures import ThreadPoolExecutor
from utils import *
from archive import directory,git,blobs

LANG=ts.Language(go.language())
P=re.compile(r"sort|qsort|bubble|insertion|selection|shellsort|quick|heap|merge|radix|bucket|counting|cocktail|comb|pancake|gnome|bogo|timsort|排序",re.I)
SKIP=re.compile(r"(?i)desc|visual|_test|_bench|mock|vendor|treap|topolog|parallel|external|security|credential|attack|malici|cve|vuln|inject|explo[it]|hash|crypt|password|cipher|network|socket|auth|cache|shellcode|/web/|bitonic|dutch|colors|sortedlist|checker|validate|issort|verify|checksort|reverse|index|search|duplicate|bogo|sleep|wiggle|partial|unique|remove|kth|median|nextpermut|wave|shuffle|print|testsort|timeit")
FIX=re.compile(r"(?i)\b(?:fix|bug|correct|wrong|broken|fail|repair|incorrect|mistake|defect|off.by|issue|regression)|修复|修正|错误|纠正|改正|解决")
def owner(r):return r.split("/")[0].lower()
def forward(r,prime):return prime and int(sha(owner(r))[:8],16)%4==0

def path_ok(s):
    return bool(re.fullmatch(r"[^\s:~\\]{1,175}\.go",s)) and P.search(s) and not SKIP.search(s)

def changes(d,r,tip,fwd):
    path=directory(d,r)
    if fwd:
        for s in git("-C",path,"-c","core.quotepath=false","ls-tree","--name-only","-r",tip).decode("utf8","replace").splitlines():
            if path_ok(s):yield dict(repo=r,file=s,b=tip)
        return
    raw=git("-C",path,"-c","core.quotepath=false","log","-400","--first-parent","--diff-merges=first-parent","--no-renames","--name-status","--format=%x1e%H %P%x1f%s",tip)
    for block in raw.decode("utf8","replace").split("\x1e")[1:]:
        line,*files=block.splitlines()
        if "\x1f" not in line:continue
        rev,title=line.split("\x1f",1)
        ids=rev.split()
        if len(ids)<2 or SKIP.search(title):continue
        for item in files:
            if item.startswith("M\t") and path_ok(item[2:]):
                yield dict(repo=r,file=item[2:],b=ids[1],c=ids[0],repair=bool(FIX.search(title)),subject=sha(title))

def nodes(n):
    yield n
    for c in n.named_children:yield from nodes(c)

def functions(raw):
    if len(raw)>88000:return {}
    src=raw.decode("utf-8-sig","replace").replace("\r\n","\n").encode()
    root=ts.Parser(LANG).parse(src).root_node
    defs={}
    for n in root.named_children:
        if n.type!="function_declaration" or n.has_error:continue
        fn=n.child_by_field_name("name").text.decode()
        if SKIP.search(fn) or fn in ("main","init"):continue
        s=n.text.decode()
        ann=n.prev_named_sibling
        doc=ann.text.decode()[:135] if ann and ann.type=="comment" and ann.end_point.row==n.start_point.row-1 else ""
        if re.search(r"(?i)\b(descending|descendingly|reverse order|unique only|no duplicates|distinct elements|positive integers only)\b|降序|倒序",doc):continue
        calls=[]
        allowed=True
        if re.search(r"(?i)//go:|/\*go:|//line|//export|(?:print|panic|recover|assert|close)\s*\(|\b(?:unsafe|runtime|syscall|import|reflect|os|exec)\b",s):continue
        for el in nodes(n):
            if el.type in ("selector_expression","go_statement","defer_statement","send_statement",
                "receive_statement","select_statement","channel_type","func_literal","goto_statement","pointer_type",
                "interpreted_string_literal","raw_string_literal","type_assertion_expression"):
                allowed=False
                break
            if el.type=="int_literal" and (len(el.text)>5 or not el.text.isdigit()):
                allowed=False
                break
            if el.type=="call_expression":
                f=el.child_by_field_name("function")
                if f.type!="identifier":allowed=False;break
                name=f.text.decode()
                if name not in {"len","cap","make","copy","append","int","uint","min","max"}:calls.append(name)
        if allowed:defs[fn]=(s,calls,n.start_point.row+1)
    out={}
    for fn,(s,calls,line) in defs.items():
        if not P.search(fn):continue
        sig=re.match(r"func\s+\w+\s*\(\s*\w+\s*\[\s*\]\s*int\s*\)\s*(?P<returns>\[\s*\]\s*int)?\s*\{",s)
        if not sig:continue
        closure=[fn]
        for f in closure:
            if f not in defs:break
            for dep in defs[f][1]:
                if dep not in closure:closure.append(dep)
        if not set(closure)<=set(defs):continue
        unit="\n\n".join(defs[z][0] for z in closure)
        clean=re.sub(r"/\*.*?\*/|//[^\n]*","",unit,flags=re.S)
        clean="\n".join(line.strip() for line in clean.splitlines() if line.strip())
        if not 90<=len(clean)<=1500 or len(closure)>4:continue
        out[fn]=dict(code=clean,returns=bool(sig["returns"]),line=line,body=sha(re.sub(r"\s+","",clean)))
    return out

def history(d,r,t,prime):
    if not t:return dict(failed=True,n=0,items=[])
    fwd=forward(r,prime)
    pairs=list(changes(d,r,t,fwd))[:180]
    files=blobs(d,r,[p[s]+":"+p["file"] for p in pairs for s in ("b" if fwd else "bc")])
    units={k:functions(z) for k,z in files.items()}
    items=[]
    for p in pairs:
        def unit(s):return units.get(p[s]+":"+p["file"],{})
        for name,x in unit("b").items():
            if not fwd:
                y=unit("c").get(name)
                if not y or y["body"]==x["body"] or x["returns"]!=y["returns"]:continue
            items.append(dict(**p,fn=name,old=x,**({} if fwd else {"new":y})))
    return dict(n=len(pairs),forward=fwd,items=items)

if __name__=="__main__":
    d=Path(sys.argv[1])
    (d/"scan").mkdir(exist_ok=True)
    prime=json.loads((d/"tips.json").read_bytes())
    tips=prime if "--first" in sys.argv else dict(prime,**json.loads((d/"extra.json").read_bytes()))
    def task(x):
        r,t=x
        f=d/"scan"/(sha(r)+".json")
        if not f.exists():
            z=history(d,r,t,r in prime)
            f.write_bytes(encode(z))
        return json.loads(f.read_bytes())
    with ThreadPoolExecutor(6) as pool:result=dict(zip(tips,pool.map(task,tips.items())))
    (d/"scan.json").write_bytes(encode(result))
    for fw in [True,False]:
        rows=[v for v in result.values() if v.get("forward")==fw]
        print(fw,len(rows),sum(v["n"] for v in rows),sum(bool(v["items"]) for v in rows),sum(len(v["items"]) for v in rows))
