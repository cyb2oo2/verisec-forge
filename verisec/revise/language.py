"""Pure bounded output expressions, interpreted directly. No eval or model imports."""
import ast
from functools import lru_cache
import math
import operator
from utils import *

BINARY={ast.Add:operator.add,ast.Sub:operator.sub,ast.Mult:operator.mul,ast.Div:operator.truediv,
        ast.Mod:operator.mod,ast.FloorDiv:operator.floordiv,ast.Pow:operator.pow}
COMPARE={ast.Eq:operator.eq,ast.NotEq:operator.ne,ast.Lt:operator.lt,ast.LtE:operator.le,
         ast.Gt:operator.gt,ast.GtE:operator.ge,ast.In:lambda x,y:x in y,ast.NotIn:lambda x,y:x not in y}
CALLS=dict(len=len,str=str,int=int,float=float,bool=bool,list=list,tuple=tuple,dict=dict,set=set,
           abs=abs,min=min,max=max,sum=sum,all=all,any=any,round=round,sorted=sorted,ord=ord,chr=chr,
           range=range,enumerate=enumerate,zip=zip,reversed=reversed)
METHODS={
 str:set("strip lstrip rstrip startswith endswith split rsplit splitlines upper lower casefold capitalize "
         "title swapcase isdigit isalpha isalnum islower isupper isspace find index count replace join "
         "zfill removeprefix removesuffix".split()),
 dict:{"get","keys","values","items"},list:{"index","count"},tuple:{"index","count"}}
ALLOWED=(ast.Expression,ast.Constant,ast.Name,ast.Load,ast.Store,ast.Compare,ast.Call,ast.Attribute,
         ast.Subscript,ast.Slice,ast.UnaryOp,ast.Not,ast.USub,ast.UAdd,ast.BinOp,ast.BoolOp,ast.And,ast.Or,
         ast.List,ast.Tuple,ast.Set,ast.Dict,ast.IfExp,ast.ListComp,ast.GeneratorExp,ast.SetComp,
         ast.JoinedStr,ast.FormattedValue,ast.comprehension,*BINARY,*COMPARE)
LIMIT=1024

def plain(text):
    return "\n".join(l.strip() for l in text.strip().splitlines()
                     if l.strip() and not l.strip().startswith("```")).strip("` ")

@lru_cache(512)
def compile_rule(text,arity):
    s=plain(text)
    require(0<len(s)<=480,"size")
    tree=ast.parse(s,mode="eval")
    nodes=list(ast.walk(tree))
    require(len(nodes)<=150 and all(isinstance(n,ALLOWED) for n in nodes),"syntax")
    names=set("xyz"[:arity])|set(CALLS)
    bound=set()
    for n in nodes:
        if isinstance(n,ast.comprehension):
            require(not bound and not n.is_async,"iteration")
            ts=n.target.elts if isinstance(n.target,ast.Tuple) else [n.target]
            require(all(isinstance(t,ast.Name) and t.id not in names for t in ts),"binding")
            bound.update(t.id for t in ts)
        if isinstance(n,ast.Attribute):
            require(any(n.attr in s for s in METHODS.values()),"attribute")
        if isinstance(n,ast.Call):
            require(not n.keywords and (isinstance(n.func,ast.Attribute) or
                isinstance(n.func,ast.Name) and n.func.id in CALLS),"call")
    require(not ({n.id for n in nodes if isinstance(n,ast.Name)}-names-bound),"name")
    return tree.body

def status(text,arity):
    if plain(text)=="?":return "refuse"
    try:compile_rule(text,arity)
    except Exception:return "invalid"
    return "program"

def execute_expr(n,args):
    budget=8000
    env=dict(zip("xyz",args))
    def ev(n):
        nonlocal budget
        budget-=1
        require(budget>=0,"steps")
        v=step(n)
        if type(v) in (int,float):
            require(abs(v)<=10**20 and math.isfinite(v),"range")
        elif type(v) in (list,tuple,set,dict,str,range):
            require(len(v)<=LIMIT and len(repr(v))<=8192,"length")
        else:require(type(v) in (bool,slice,type(None)),"value")
        return v
    def step(n):
        if isinstance(n,ast.Constant):return n.value
        if isinstance(n,ast.Name):return env[n.id]
        if isinstance(n,(ast.Tuple,ast.List,ast.Set)):return {ast.Tuple:tuple,ast.List:list,ast.Set:set}[type(n)](ev(z) for z in n.elts)
        if isinstance(n,ast.Dict):return {ev(k):ev(v) for k,v in zip(n.keys,n.values)}
        if isinstance(n,ast.Slice):return slice(*(ev(v) if v else None for v in [n.lower,n.upper,n.step]))
        if isinstance(n,ast.Subscript):return ev(n.value)[ev(n.slice)]
        if isinstance(n,ast.IfExp):return ev(n.body if ev(n.test) else n.orelse)
        if isinstance(n,ast.Compare):
            a=ev(n.left)
            for op,z in zip(n.ops,n.comparators):
                b=ev(z)
                if not COMPARE[type(op)](a,b):return False
                a=b
            return True
        if isinstance(n,ast.BoolOp):
            for item in n.values:
                v=ev(item)
                if bool(v)==isinstance(n.op,ast.Or):break
            return v
        if isinstance(n,ast.UnaryOp):return {ast.Not:operator.not_,ast.UAdd:operator.pos,ast.USub:operator.neg}[type(n.op)](ev(n.operand))
        if isinstance(n,ast.BinOp):
            a,b=ev(n.left),ev(n.right)
            if isinstance(n.op,ast.Add) and type(a)==type(b) and type(a) in (str,list,tuple):return a+b
            if isinstance(n.op,ast.Mult) and type(a)==str and type(b)==int and abs(b)<=128:return a*b
            require(type(a) in (int,float) and type(b) in (int,float),"numeric")
            if isinstance(n.op,ast.Pow):require(abs(b)<=64 and a>=0,"power")
            return BINARY[type(n.op)](a,b)
        if isinstance(n,ast.FormattedValue):
            require(n.conversion in (-1,115,114),"format")
            v=ev(n.value)
            spec=ev(n.format_spec) if n.format_spec else ""
            require(re.fullmatch(r"(?:\.\d{1,2})?[fd]?",spec),"precision")
            return format({-1:v,115:str(v),114:repr(v)}[n.conversion],spec)
        if isinstance(n,ast.JoinedStr):return "".join(ev(z) for z in n.values)
        if isinstance(n,(ast.ListComp,ast.GeneratorExp,ast.SetComp)):
            g,=n.generators
            seq=ev(g.iter)
            require(len(seq)<=128,"iteration")
            values=[]
            for v in seq:
                if isinstance(g.target,ast.Tuple):
                    for t,x in zip(g.target.elts,v,strict=True):env[t.id]=x
                else:env[g.target.id]=v
                if all(ev(p) for p in g.ifs):values.append(ev(n.elt))
            for t in ast.walk(g.target):
                if isinstance(t,ast.Name):env.pop(t.id,None)
            return set(values) if isinstance(n,ast.SetComp) else values
        if isinstance(n,ast.Call):
            a=[ev(v) for v in n.args]
            if isinstance(n.func,ast.Name):
                fn=n.func.id
                if fn=="round" and len(a)>1:require(abs(a[1])<50,"round")
                v=CALLS[fn](*a)
                return list(v) if fn in ("reversed","zip","enumerate") else v
            x=ev(n.func.value)
            m=n.func.attr
            require(m in METHODS.get(type(x),set()),"method")
            if m=="zfill":require(abs(a[0])<=LIMIT,"pad")
            if m=="replace":require(len(x)*(len(a[1])+1)<=32768,"replace")
            v=getattr(type(x),m)(x,*a)
            return list(v) if m in ("keys","values","items") else v
        raise ValueError("node")
    return ev(n)

def predict(text,x):
    try:
        v=execute_expr(compile_rule(text,len(x)),x)
        require(type(v) in (int,str) and len(encode(v))<=512,"return")
        return v
    except Exception:return None

def strict_json(s):
    return json.loads(plain(s),parse_constant=lambda _:None)

def value(s):
    try:
        v=strict_json(s)
        if type(v) in (str,int) and len(encode(v))<=512:return v
    except Exception:pass
    return None

def safe_input(p,x):
    types=p["types"].split()
    if type(x)!=list or len(x)!=len(types):return False
    for a,t in zip(x,types):
        if t=="string":
            if type(a)!=str or len(a)>96:return False
        elif type(a)!=int or abs(a)>2**62:return False
    if len(x)==3 and (abs(x[0])+abs(x[1])>10**6 or not 0<=x[2]<=35):return False
    return True

def proposed(p,text):
    try:
        x,y=strict_json(text)
        require(safe_input(p,x) and type(y) in (int,str) and len(encode([x,y]))<=750,"probe")
        return dict(x=x,y=y)
    except Exception:return None
