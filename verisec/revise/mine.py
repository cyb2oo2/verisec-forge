"""Mine only ordinary utility examples from concrete upstream Python assertions."""
import ast
import sys
import warnings
import itertools
from concurrent.futures import ThreadPoolExecutor
from utils import *
from archive import git,blobs,directory

warnings.simplefilter("ignore",SyntaxWarning)
BLOCK=re.compile(r"(?i)secur|malici|prototype|inject|explo[iy]|unsafe|redos|denial|infinite|vuln|overflow|bomb|dos\b|timeout|crash|exhaust|attack|revert|malform|pathological|crypt|cipher|rsa\b|auth|password|http|certifi|package.install|pickle|sandbox|tokeniz|secret|elliptic|hash|digest|prime|factoriz|modular|network|sql|cookie|shell|server|socket|path.travers|cve\b|memory.leak|traversal|url|html|xml|regex|regular.expression|proxy|permission|request|headers|binary|unsafe|untrusted|redirect|arbitrary|decode|parser|loader|cache|unicode.escape|sanitiz|escap|encoding|filesystem|subprocess|xss|denial|serialize|unsafe|malware|danger|command|format.string|address|waf\b|buffer|ipv[46]|email|os\.path|brute|logarithm|discrete.log|aes\b")
TEST=re.compile(r"(?i)(^|/)(test\w*|_?tests?|specs?)(/|\.py)|(_tests?|_test_suite)\.py$")
IGNORE=re.compile(r"(?i)^(?:build|doc|script|setup|ci/|example|bench|tool/)|fixtures?|mock|vendor|translations?|migrations?|conftest|__init__\.py\.in")
HINT=re.compile(r"(?i)(?:fix|correct|bug|wrong|proper|regression|should|accurate|mistake|issue|broken|rounding|handle|edge case|fails?|support|missing|negative|zero|empty|invalid|error|improve|special case|adjust|off.by|respect|ensure|typo|removed?)")

def changes(d,r,t):
    data=git("-C",directory(d,r),"log","--no-merges","--format=%x1e%H %P %s","--name-status","--no-renames",t)
    for entry in data.decode("utf8","replace").split("\x1e")[1:]:
        lines=entry.splitlines()
        f=lines[0].split(" ",2)
        if len(f)!=3 or len(f[1])!=40 or BLOCK.search(f[2]) or not HINT.search(f[2]):continue
        paths=[s[2:] for s in lines[1:] if re.fullmatch(r"[MA]\t[\w/.-]{1,145}\.py",s) and not IGNORE.search(s[2:]) and not BLOCK.search(s[2:])]
        src=[s for s in paths if not TEST.search(s)]
        tests=[s for s in paths if TEST.search(s)]
        if 1<=len(src)<=4 and len(tests)<=6:
            yield dict(repo=r,b=f[1],c=f[0],title=f[2],src=src,tests=tests)

def simple(v):
    if type(v) in (int,float,bool,str,type(None)):
        if type(v)==int:require(abs(v)<10**14,"int")
        if isinstance(v,str):require(len(v)<=128,"length")
    elif type(v) in (tuple,list,dict):
        if isinstance(v,dict):require(all(type(k)==str for k in v),"keys")
        for z in (v.values() if isinstance(v,dict) else v):simple(z)
    else:raise ValueError("type")
    require(len(encode(v))<=240,"size")
    return v

def name(n):
    return getattr(n,"attr",getattr(n,"id",""))

def examples(text,tree):
    def example(call,y,source,num,env=None):
        if not isinstance(call,ast.Call) or not 1<=len(call.args)<=4 or call.keywords:return
        def lit(s):
            return env[s.id] if env and isinstance(s,ast.Name) and s.id in env else simple(ast.literal_eval(s))
        try:
            x=tuple(lit(z) for z in call.args)
            value=lit(y) if isinstance(y,ast.AST) else y
            simple(x)
            fn=name(call.func)
            if fn and not BLOCK.search(fn):
                yield dict(fn=fn,x=repr(x),y=repr(value),n=num,kind=source)
        except Exception:pass

    def inspect(n,env=None,ln=None):
        n0=ln or n.lineno
        if isinstance(n,ast.Assert):
            z=n.test
            if isinstance(z,ast.Compare) and len(z.ops)==1 and isinstance(z.ops[0],(ast.Eq,ast.Is)):
                a,b=z.left,z.comparators[0]
                yield from example(a,b,"assert",n0,env)
                yield from example(b,a,"assert",n0,env)
            elif isinstance(z,ast.Call):yield from example(z,True,"truth",n0,env)
            elif isinstance(z,ast.UnaryOp) and isinstance(z.op,ast.Not):yield from example(z.operand,False,"truth",n0,env)
        elif isinstance(n,ast.Call):
            if name(n.func) in ("assertEqual","assertEquals","assertIs") and len(n.args)>=2:
                for a,b in (n.args[:2],n.args[:2][::-1]):
                    yield from example(a,b,"unittest",n0,env)
            if name(n.func) in ("assertTrue","assertFalse") and n.args:
                yield from example(n.args[0],name(n.func)=="assertTrue","truth",n0,env)

    if tree:
        for n in ast.walk(tree):
            if isinstance(n,(ast.Assert,ast.Call)):yield from inspect(n)
            if isinstance(n,ast.FunctionDef) and n.name.startswith("test"):
                for dec in n.decorator_list:
                    if isinstance(dec,ast.Call) and name(dec.func)=="parametrize" and len(dec.args)>=2:
                        try:
                            keys=ast.literal_eval(dec.args[0])
                            if isinstance(keys,str):keys=[s.strip() for s in keys.split(",")]
                            for entry in dec.args[1].elts:
                                try:
                                    values=simple(ast.literal_eval(entry))
                                    env=dict(zip(keys,values,strict=True))
                                    for z in ast.walk(n):
                                        if isinstance(z,(ast.Assert,ast.Call)):yield from inspect(z,env,entry.lineno)
                                except Exception:continue
                        except Exception:continue
    lines=text.splitlines()
    for i,v in enumerate(lines[:-1]):
        if v.strip().startswith(">>> "):
            try:
                call=ast.parse(v.strip()[4:].strip(),mode="eval").body
                value=simple(ast.literal_eval(lines[i+1].strip()))
                yield from example(call,value,"doc",i+1)
            except Exception:continue

def parse(raw):
    s=raw.decode("utf-8-sig","replace")
    try:tree=ast.parse(s)
    except Exception:tree=None
    fns={}
    if tree:
        for z in tree.body:
            if isinstance(z,ast.FunctionDef) and not BLOCK.search(z.name) and z.end_lineno-z.lineno<=135:
                fns[z.name]=[z.lineno,z.end_lineno,sha(ast.dump(z))]
    tests={}
    if ">>>" in s or "assert" in s:
        for z in examples(s,tree):tests.setdefault(z.pop("fn"),{})[z.pop("x")]=z
    return fns,tests

def scan(d,r,tip):
    if not tip:return dict(count=0,rows=[])
    cs=list(changes(d,r,tip))
    out=[]
    for i in range(0,len(cs),36):
        block=cs[i:i+36]
        files=blobs(d,r,(p[t]+":"+f for p in block for f in p["src"]+p["tests"] for t in "bc"))
        parsed={k:parse(raw) for k,raw in files.items() if len(raw)<280000 and (b">>>" in raw or b"assert" in raw or any(k.endswith(":"+f) for p in block if p["tests"] for f in p["src"]))}
        for p in block:
            def get(f,t):return parsed.get(p[t]+":"+f,({},{}))
            for src in p["src"]:
                l,h=(get(src,t)[0] for t in "bc")
                for fn in sorted(set(l)&set(h)):
                    if l[fn][-1]==h[fn][-1]:continue
                    left,right=({x:dict(**v,path=f) for f in [src,*p["tests"]] for x,v in get(f,t)[1].get(fn,{}).items()} for t in "bc")
                    fresh={x:v for x,v in right.items() if x not in left}
                    if fresh:
                        out.append(dict(**p,entry=src,fn=fn,old=left,new=fresh))
    return dict(count=len(cs),rows=out)

def task(a):
    r,tip=a
    target=folder/"scan"/(r.replace("/","__")+".json")
    if not target.exists():
        z=scan(folder,r,tip)
        target.write_bytes(encode(z))
    z=json.loads(target.read_bytes())
    print(r,z["count"],len(z["rows"]),flush=True)
    return z

if __name__=="__main__":
    folder=Path(sys.argv[1])
    (folder/"scan").mkdir(exist_ok=True)
    tips=json.loads((folder/"tips.json").read_bytes())
    with ThreadPoolExecutor(5) as pool:
        out=dict(zip(tips,pool.map(task,tips.items())))
    (folder/"screen.json").write_bytes(encode(out))
    print(sum(len(v['rows']) for v in out.values()))
