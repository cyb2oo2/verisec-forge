"""Syntactic selection from pinned Python files. Never imports a module from a repository."""
import ast
from concurrent.futures import ThreadPoolExecutor
from collect import eligible, re
from common import *
from archive import directory, blobs, git

NAMES = set("maxprofit mincostclimbingstairs maxarea trap lengthoflis findlengthoflcis wigglemaxlength maxturbulencesize totalfruit maxproduct rob".split())
MATCH = re.compile(r"(?i)(?<!\d)0*(11|42|121|122|152|198|300|376|674|746|904|978)(?!\d)|profit|fruit|stock|ascend|increas|turbulen|water|climb|robb|wiggle|container|product|trap|subsequence|stair")
SKIP = re.compile(r"(?i)vendor|site-packages|security|attac|cipher|password|crypt|exploit|vuln|injection|malware|/test|\.venv|/lib/")
ALLOWED = set("""FunctionDef arguments arg Assign AugAssign Expr Return If For While Break Continue Pass
Name Constant List Tuple Subscript Slice BinOp UnaryOp Call BoolOp Compare IfExp
Load Store Add Sub Mult FloorDiv Mod UAdd USub And Or Not Eq NotEq Lt Gt LtE GtE""".split())
BUILT = {"max","min","abs","range","enumerate","len","float","int","sum"}


class Rename(ast.NodeTransformer):
    def __init__(self, name):
        self.name = name

    def visit_Name(self,n):
        return ast.copy_location(ast.Name(id="items",ctx=n.ctx),n) if n.id==self.name else n


def safe(f):
    """Strict integer/list subset. Input values are bounded. Use a separate limited worker too."""
    if len(list(ast.walk(f)))>260:
        return False
    for n in ast.walk(f):
        if type(n).__name__ not in ALLOWED or (isinstance(n,ast.FunctionDef) and n is not f):
            return False
        if isinstance(n,ast.Constant):
            if type(n.value) is int and abs(n.value)<=1000:
                continue
            if type(n.value) is str and n.value.lower() in ("inf","-inf","infinity","-infinity"):
                continue
            return False
        if isinstance(n,ast.Name) and (not n.id.isascii() or "__" in n.id or n.id.startswith("_audit")):
            return False
        if isinstance(n,ast.Name) and (n.id in BUILT) and isinstance(n.ctx,ast.Store):
            return False
        if isinstance(n,ast.Call) and (not isinstance(n.func,ast.Name) or n.func.id not in BUILT or n.keywords):
            return False
        if isinstance(n,ast.While) and n.orelse:
            return False
    return True


def extract(raw):
    try:
        tree=ast.parse(raw.decode("utf-8-sig"))
    except (SyntaxError, UnicodeError, ValueError, RecursionError):
        return
    for f in ast.walk(tree):
        if not isinstance(f,ast.FunctionDef) or f.name.lower().replace("_","") not in NAMES:
            continue
        name=f.name
        a=f.args
        args=[t.arg for t in a.args]
        if args and args[0]=="self":
            args=args[1:]
        if len(args)!=1 or a.vararg or a.kwarg or a.kwonlyargs or a.posonlyargs or a.defaults or f.decorator_list:
            continue
        param=args[0]
        if param in BUILT or any(isinstance(n,ast.Name) and (n.id=="self" or (n.id=="items" and param!="items")) for n in ast.walk(f)):
            continue
        f.body=[s for s in f.body if not (isinstance(s,ast.Expr) and isinstance(s.value,ast.Constant) and type(s.value.value) is str)]
        f.returns=None
        f.args=ast.arguments(posonlyargs=[],args=[ast.arg(arg=param)],kwonlyargs=[],kw_defaults=[],defaults=[])
        if getattr(f,"type_params",None) or not safe(f):
            continue
        loops=[s for s in f.body if type(s) in (ast.For,ast.While)]
        if len(loops)!=1 or not isinstance(f.body[-1],ast.Return):
            continue
        if any(isinstance(n,(ast.Return,ast.Break,ast.Continue)) for n in ast.walk(loops[0])):
            continue
        clean=ast.unparse(f)
        f.name="evaluate"
        f.args.args[0].arg="items"
        view=ast.unparse(Rename(param).visit(f))
        if len(view)>780:
            continue
        yield dict(fn=name,line=f.lineno,canonical=sha(clean),view=sha(view)),clean,view


def inspect(d,r,rev):
    if not rev:
        return {}
    info=git("-C",directory(d,r),"-c","core.quotepath=false","ls-tree","-lr",rev).decode("utf-8","replace")
    paths=[]
    for line in info.splitlines():
        if "\t" not in line:
            continue
        spec,path=line.split("\t",1)
        size=spec.split()[-1]
        if path.endswith(".py") and size.isdigit() and int(size)<46000 and not SKIP.search(path) and '"' not in path:
            paths.append(path)
    names=sorted(paths,key=lambda path:(not MATCH.search(path),path))[:1600]
    found={}
    for ref,raw in blobs(d,r,[rev+":"+path for path in names]).items():
        if not any(s in raw.lower().replace(b"_",b"") for s in (b"max",b"rob",b"trap",b"length",b"fruit",b"climb")):
            continue
        for m,plain,view in extract(raw):
            m.update(repo=r,rev=rev,file=ref[41:])
            found[sha(m)[:14]]=dict(meta=m,plain=plain,code=view)
    return found


def scan(d,tips):
    with ThreadPoolExecutor(5) as pool:
        allparts=pool.map(lambda r:inspect(d,r,tips[r]), sorted(tips))
        return {k:v for part in allparts for k,v in part.items()}


if __name__=="__main__":
    import warnings
    warnings.simplefilter("ignore",SyntaxWarning)
    d=Path(sys.argv[1]).resolve()
    tips=read(d/"tips.json")
    if "--extra" in sys.argv:
        tips.update(read(d/"extra.json"))
    pool=scan(d,tips)
    save(d/("pool2.json" if "--extra" in sys.argv else "pool.json"),pool,True)
    from collections import Counter
    print(len(pool),len({v["meta"]["repo"] for v in pool.values()}),Counter(v["meta"]["fn"] for v in pool.values()))
