"""A small, bounded interpreter. Model text never enters Python eval, exec or a shell."""
import ast
import datetime as dt
import math
import operator as op
import re
from functools import lru_cache
from common import require

BINARY = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv,
          ast.Mod: op.mod, ast.FloorDiv: op.floordiv}
COMPARE = {ast.Eq: op.eq, ast.NotEq: op.ne, ast.Lt: op.lt, ast.LtE: op.le,
           ast.Gt: op.gt, ast.GtE: op.ge, ast.Is: op.is_, ast.IsNot: op.is_not,
           ast.In: lambda x, y: x in y, ast.NotIn: lambda x, y: x not in y}
TYPES = dict(int=int, float=float, bool=bool, str=str, tuple=tuple, list=list, set=set, dict=dict)
iso = dt.datetime.fromisoformat
CALLS = dict(**TYPES, len=len, abs=abs, min=min, max=max, sum=sum, all=all, any=any, round=round,
             sorted=sorted, type=type, isinstance=isinstance, range=range, enumerate=enumerate, zip=zip,
             weekday=lambda s: iso(s).weekday(), seconds=lambda x, y: (iso(x) - iso(y)).total_seconds(),
             days=lambda x, y: (iso(x) - iso(y)).days)
METHODS = {
    str: set("strip lstrip rstrip startswith endswith split rsplit splitlines upper lower casefold "
             "isdigit isalpha isalnum islower isupper isspace find index count replace join zfill".split()),
    dict: set("get keys values items".split()), list: {"index", "count"}, tuple: {"index", "count"}}
NODES = (ast.Expression, ast.Constant, ast.Name, ast.Load, ast.Store, ast.Compare, ast.Call, ast.Attribute,
         ast.Subscript, ast.Slice, ast.UnaryOp, ast.Not, ast.USub, ast.UAdd, ast.BinOp, ast.BoolOp, ast.And,
         ast.Or, ast.List, ast.Tuple, ast.Set, ast.Dict, ast.IfExp, ast.ListComp, ast.GeneratorExp,
         ast.SetComp, ast.comprehension, *BINARY, *COMPARE)
LIMIT = 2048


@lru_cache(None)
def compile_rule(src, result):
    require(0 < len(src) <= 400, "length")
    tree = ast.parse(src, mode="eval")
    nodes = list(ast.walk(tree))
    require(len(nodes) <= 130 and all(isinstance(n, NODES) for n in nodes), "grammar")
    bound = set()
    for n in nodes:
        if isinstance(n, ast.comprehension):
            require(not bound and not n.is_async and isinstance(n.target, ast.Name), "iteration")
            require(n.target.id not in set("xyzwr") | set(CALLS), "shadow")
            bound.add(n.target.id)
        if isinstance(n, ast.Attribute):
            require(any(n.attr in names for names in METHODS.values()), "attribute")
        if isinstance(n, ast.Call):
            require(not n.keywords and (isinstance(n.func, ast.Attribute) or
                    isinstance(n.func, ast.Name) and n.func.id in CALLS), "call")
    names = {n.id for n in nodes if isinstance(n, ast.Name)}
    require(not names - set("xyzwr") - bound - set(CALLS), "unknown name")
    require(("r" in names) == result, "output binding")
    return tree.body


def parse(text, sources):
    # Only presentation wrappers, never a repair to the generated logic.
    lines = [s.strip() for s in text.strip().splitlines() if s.strip() and not s.strip().startswith("```")]
    if len(lines) != 1:
        return dict(status="format")
    line = lines[0].strip("` ")
    if line == "?":
        return dict(status="abstain")
    fields = [s.strip().strip("`").strip() for s in line.split("|")]
    if len(fields) != 3:
        return dict(status="format")
    ref, when, test = fields
    ref = ref.strip("[]")
    if ref not in sources:
        return dict(status="citation")
    try:
        compile_rule(when, False)
        compile_rule(test, True)
    except (ValueError, SyntaxError, RecursionError) as exc:
        return dict(status="invalid", reason=str(exc).splitlines()[0])
    return dict(status="valid", source=ref, when=when, test=test)


def bounded(v):
    if type(v) in (int, float):
        require(abs(v) <= 1e16 and math.isfinite(v), "range")
    elif type(v) in (list, dict, str, tuple, set, range):
        require(len(v) <= LIMIT, "size")
    elif type(v) not in (bool, type, type(None), slice):
        raise TypeError("unsupported value")
    return v


def truth(node, env):
    remaining = 5000

    def ev(n):
        nonlocal remaining
        remaining -= 1
        require(remaining >= 0, "steps")
        return bounded(step(n))

    def step(n):
        if isinstance(n, ast.Name):
            return env[n.id] if n.id in env else TYPES[n.id]
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return {ast.List: list, ast.Tuple: tuple, ast.Set: set}[type(n)](ev(a) for a in n.elts)
        if isinstance(n, ast.Dict):
            return {ev(k): ev(v) for k, v in zip(n.keys, n.values)}
        if isinstance(n, ast.Slice):
            return slice(*(ev(x) if x else None for x in (n.lower, n.upper, n.step)))
        if isinstance(n, ast.Subscript):
            return ev(n.value)[ev(n.slice)]
        if isinstance(n, ast.Compare):
            l = ev(n.left)
            for op_, rhs in zip(n.ops, n.comparators):
                r = ev(rhs)
                if not COMPARE[type(op_)](l, r):
                    return False
                l = r
            return True
        if isinstance(n, ast.UnaryOp):
            return {ast.Not: op.not_, ast.UAdd: op.pos, ast.USub: op.neg}[type(n.op)](ev(n.operand))
        if isinstance(n, ast.IfExp):
            return ev(n.body if ev(n.test) else n.orelse)
        if isinstance(n, ast.BinOp):
            a, b = ev(n.left), ev(n.right)
            if type(a) == type(b) == str and isinstance(n.op, ast.Add):
                return a + b
            require(type(a) in (int, float) and type(b) in (int, float), "numeric operation")
            return BINARY[type(n.op)](a, b)
        if isinstance(n, ast.BoolOp):
            for child in n.values:
                v = ev(child)
                if bool(v) == isinstance(n.op, ast.Or):
                    return v
            return v
        if isinstance(n, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
            gen, = n.generators
            seq = ev(gen.iter)
            require(len(seq) <= 128, "iteration")
            items = []
            for item in seq:
                env[gen.target.id] = item
                if all(ev(pred) for pred in gen.ifs):
                    items.append(ev(n.elt))
            env.pop(gen.target.id, None)
            return set(items) if isinstance(n, ast.SetComp) else items
        if isinstance(n, ast.Call):
            args = [ev(a) for a in n.args]
            if isinstance(n.func, ast.Name):
                name = n.func.id
                if name in ("type", "str", "int", "float", "bool", "abs", "len", "list", "tuple", "set", "dict"):
                    require(len(args) == 1, "arity")
                if name == "round" and len(args) > 1:
                    require(abs(args[1]) <= 18, "precision")
                val = CALLS[name](*args)
                return list(val) if name in ("enumerate", "zip") else val
            receiver, method = ev(n.func.value), n.func.attr
            require(method in METHODS.get(type(receiver), set()), "method")
            if method == "zfill":
                require(0 <= args[0] <= LIMIT, "padding")
            if method == "replace":
                require(len(receiver) * (len(args[1]) + 1) <= 16384, "replacement")
            val = getattr(type(receiver), method)(receiver, *args)
            return list(val) if method in ("keys", "values", "items") else val
        raise ValueError("node")

    value = ev(node)
    require(type(value) is bool, "predicate must be Boolean")
    return value


def check_contract(rule, args, result):
    if rule["status"] != "valid":
        return "defer"
    env = dict(zip("xyzw", args))
    try:
        if not truth(compile_rule(rule["when"], False), env):
            return "outside"
        return "pass" if truth(compile_rule(rule["test"], True), dict(env, r=result)) else "alarm"
    except (ValueError, TypeError, ArithmeticError, KeyError, IndexError, AttributeError, RecursionError):
        return "error"
