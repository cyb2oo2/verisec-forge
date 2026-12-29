"""Parse concrete developer assertions. Only JSON-like input literals are eligible."""
import ast
import math
import re
import tree_sitter as ts
import tree_sitter_javascript as js
from utils import sha,encode

LANG=ts.Language(js.language())
EQ={"equal","deepequal","strictEqual".lower(),"deepstrictequal","same","is","equals","eq","assertequal","assertstrictequal","eql","tobe","toequal","tostrictequal","shouldbe","be"}
BOOL={"true":True,"false":False,"null":None}


def lit(n):
    t=n.type
    if t in BOOL:
        return BOOL[t]
    if t=="string" and not re.search(br"\\(?![\\'\"ntbrfu/])",n.text):
        x=ast.literal_eval(n.text.decode().replace("\\/","/"))
        if len(x)<=96 and isinstance(x,str) and "\\u" not in x:
            x.encode()
            return x
    if t in ("unary_expression","number") and re.fullmatch(rb'-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][-+]?\d+)?',n.text):
        z=float(n.text)
        if math.isfinite(z) and abs(z)<1e12:return int(z) if z.is_integer() else z
    if t=="array" and len(n.named_children)<=12 and not re.search(rb'\[\s*,|,\s*,',n.text):
        return [lit(v) for v in n.named_children]
    if t=="object" and len(n.named_children)<=7:
        r={}
        for p in n.named_children:
            if p.type!="pair":raise ValueError
            k=p.child_by_field_name("key")
            key=lit(k) if k.type=="string" else k.text.decode()
            if not re.fullmatch(r"[a-zA-Z]\w*",key) or key in r or key in {"prototype","constructor"}:raise ValueError
            r[key]=lit(p.child_by_field_name("value"))
        return r
    raise ValueError(t)


def func(n):
    return n.child_by_field_name("function")


def args(n):
    if n is None or n.type!="call_expression":raise ValueError
    return n.child_by_field_name("arguments").named_children


def callee(n):
    return func(n).text.decode()


def binding(n):
    txt=callee(n)
    a=args(n)
    method=txt.split(".")[-1].lower()
    if method in EQ and len(a)>=1:
        if txt.startswith(("expect(","assert(")):
            cur=func(n)
            while cur.type=="member_expression":
                cur=cur.child_by_field_name("object")
            if re.search(r"\.not\b",txt):raise ValueError
            return args(cur)[0],lit(a[0])
        if len(a)>=2 and re.fullmatch(r'(?:\w+\.)?\w+',txt):
            return a[0],lit(a[1])
    if method in ("tobetruthy","tobefalsy","tobetrue","tobefalse") and txt.startswith("expect(") and ".not." not in txt:
        return args(func(n).child_by_field_name("object"))[0],method in ("tobetruthy","tobetrue")
    if method in ("true","false","assert","ok","notok","asserttrue","assertfalse") and a:
        child=a[0]
        if child.type=="binary_expression" and child.child_by_field_name("operator").text in (b"==",b"==="):
            return child.child_by_field_name("left"),lit(child.child_by_field_name("right"))
        value=method not in ("false","notok","assertfalse")
        if child.type=="unary_expression" and child.text.startswith(b"!"):
            return child.named_children[0],not value
        return child,value
    raise ValueError


def records(raw):
    root=ts.Parser(LANG).parse(raw).root_node
    stack=[root]
    found=[]
    while stack:
        n=stack.pop()
        stack.extend(reversed(n.named_children))
        if n.type!="call_expression" or n.end_byte-n.start_byte>480 or n.has_error:continue
        try:
            call,y=binding(n)
            aa=args(call)
            if not 1<=len(aa)<=4:continue
            f=callee(call)
            if not re.fullmatch(r"[$a-zA-Z_]\w*(?:\.\w+){0,2}",f):continue
            x=[lit(z) for z in aa]
            if len(encode(x))>175 or len(encode(y))>165:continue
            if re.search(r"https?://|[a-z]:\\\\|\\u0000",encode(x).decode(),re.I):continue
            found.append(dict(fn=f,args=x,y=y,lines=[n.start_point.row+1,n.end_point.row+1],digest=sha(n.text)))
        except (ValueError,IndexError,AttributeError,UnicodeError,SyntaxError,TypeError,OverflowError):
            continue
    return found


def groups(raw):
    result={}
    for el in records(raw):
        g=result.setdefault(el["fn"],{})
        k=sha(el["args"])
        if k not in g:g[k]=el
        elif g[k] and sha(g[k]["y"])!=sha(el["y"]):g[k]=None
    return {fn:{k:v for k,v in g.items() if v is not None} for fn,g in result.items()}
