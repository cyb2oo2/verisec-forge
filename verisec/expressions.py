"""Small expression interpreter. There is deliberately no Python eval or model-code execution."""
import ast
import operator as op
import re
import math

BIN = {ast.Add:op.add, ast.Sub:op.sub, ast.Mult:op.mul, ast.Div:op.truediv, ast.FloorDiv:op.floordiv, ast.Mod:op.mod}
CMP = {ast.Eq:op.eq, ast.NotEq:op.ne, ast.Lt:op.lt, ast.LtE:op.le, ast.Gt:op.gt, ast.GtE:op.ge,
       ast.Is:op.is_, ast.IsNot:op.is_not, ast.In:lambda x,y:x in y, ast.NotIn:lambda x,y:x not in y}
CALL = dict(len=len,abs=abs,str=str,int=int,float=float,round=round,min=min,max=max,type=type,
            isinstance=isinstance,bool=bool)
METHODS = "startswith endswith split strip replace find index count".split()
NODES = (ast.Expression,ast.Constant,ast.Name,ast.Load,ast.Compare,ast.Call,ast.Attribute,ast.Subscript,
         ast.Slice,ast.UnaryOp,ast.Not,ast.USub,ast.UAdd,ast.BinOp,ast.BoolOp,ast.And,ast.Or,
         ast.List,ast.Tuple,*BIN,*CMP)

def compile_expr(s,mode):
    if not 1<=len(s)<=280:
        raise ValueError("length")
    tree=ast.parse(s,mode="eval")
    nodes=list(ast.walk(tree))
    if len(nodes)>85:
        raise ValueError("complexity")
    names={n.id for n in nodes if isinstance(n,ast.Name)}
    required={"a","b"} if mode=="M" else {"a"}
    allowed=set("xyab" if mode=="M" else "xa")
    if not required<=names or names-allowed-set(CALL):
        raise ValueError("bindings")
    for n in nodes:
        if not isinstance(n,NODES):
            raise ValueError("syntax")
        if isinstance(n,ast.Attribute) and n.attr not in METHODS:
            raise ValueError("method")
        if isinstance(n,ast.Call) and not (isinstance(n.func,ast.Name) and n.func.id in CALL or
                isinstance(n.func,ast.Attribute)):
            raise ValueError("call")
        if isinstance(n,ast.Call) and n.keywords:
            raise ValueError("keywords")
    return tree.body

def bounded(v):
    if type(v) in (int,float) and (abs(v)>10**16 or not math.isfinite(v)):
        raise ValueError("range")
    if type(v) in (str,tuple,list) and len(v)>512:
        raise ValueError("size")
    if type(v) not in (int,float,str,list,tuple,bool,type,type(None),slice):
        raise ValueError("type")
    return v

def truth(node,env):
    def ev(n):
        return bounded(step(n))
    def step(n):
        if isinstance(n,ast.Name):
            if n.id in env:
                return env[n.id]
            if n.id in ("int","float","str","bool"):
                return CALL[n.id]
            raise ValueError("name")
        if isinstance(n,ast.Constant):
            return n.value
        if isinstance(n,(ast.List,ast.Tuple)):
            return (list if isinstance(n,ast.List) else tuple)(ev(x) for x in n.elts)
        if isinstance(n,ast.UnaryOp):
            return {ast.Not:op.not_,ast.USub:op.neg,ast.UAdd:op.pos}[type(n.op)](ev(n.operand))
        if isinstance(n,ast.Subscript):
            v=ev(n.value)
            if type(v) not in (list,str,tuple):
                raise TypeError
            return v[ev(n.slice)]
        if isinstance(n,ast.Slice):
            return slice(*(ev(x) if x else None for x in (n.lower,n.upper,n.step)))
        if isinstance(n,ast.Compare):
            a=ev(n.left)
            for c,b in zip(n.ops,n.comparators,strict=True):
                b=ev(b)
                if not CMP[type(c)](a,b):
                    return False
                a=b
            return True
        if isinstance(n,ast.BinOp):
            a,b=ev(n.left),ev(n.right)
            if isinstance(n.op,ast.Add) and type(a)==type(b)==str:
                return a+b
            if type(a) not in (int,float) or type(b) not in (int,float):
                raise TypeError
            return BIN[type(n.op)](a,b)
        if isinstance(n,ast.BoolOp):
            for x in n.values:
                v=ev(x)
                if bool(v)==isinstance(n.op,ast.Or):
                    break
            return v
        if isinstance(n,ast.Call):
            args=[ev(x) for x in n.args]
            if isinstance(n.func,ast.Name):
                name=n.func.id
                if name in ("type","str","bool","float","int","abs","len") and len(args)!=1:
                    raise ValueError("arity")
                if name=="round" and len(args)>1 and abs(args[1])>20:
                    raise ValueError("round")
                return CALL[name](*args)
            receiver=ev(n.func.value)
            if type(receiver)!=str or n.func.attr not in METHODS:
                raise ValueError("receiver")
            return getattr(str,n.func.attr)(receiver,*args)
        raise ValueError("node")
    v=ev(node)
    if type(v)!=bool:
        raise ValueError("boolean required")
    return v

def parse(text,mode):
    lines=[l.strip() for l in text.splitlines() if re.match("^"+mode+r"\s",l.strip())]
    if len(lines)!=1:
        return {"status":"format"}
    if lines[0]==mode+" ?":
        return {"status":"abstain"}
    parts=lines[0].split(maxsplit=2 if mode=="P" else 3)
    if (len(parts)!=(3 if mode=="P" else 4) or parts[1] not in list("IADCR")
        or (mode=="M" and parts[2] not in ("T1","T2"))):
        return {"status":"format"}
    try:
        compile_expr(parts[-1],mode)
    except (ValueError,SyntaxError,RecursionError):
        return {"status":"invalid"}
    return dict(status="valid",mode=mode,source=parts[1],t=int(parts[2][-1]) if mode=="M" else 0,expr=parts[-1])
