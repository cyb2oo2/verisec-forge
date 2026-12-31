"""Operator exchanges at fixed columns. No added statements or changes to variable names."""
import ast
import io
import itertools
import tokenize
from collections import Counter, defaultdict

# Exact replacements keep character offsets, tokens, and identifier positions.
PAIRS=(("min","max"),("<",">"),("<=",">="),("==","!="),("+","-"),("+","*"),("-","*"),
       ("+=","-="),("+=","*="),("-=","*="),("==",">="),("==","<="))


def operators(src):
    sites=defaultdict(list)
    for t in tokenize.generate_tokens(io.StringIO(src).readline):
        if t.string in {v for pair in PAIRS for v in pair}:
            sites[t.string].append(t.start)
    for a,b in PAIRS:
        for lo,hi in itertools.product(sites[a],sites[b]):
            yield dict(symbols=[a,b],at=[list(lo),list(hi)])


def swap(src,edit):
    lines=src.splitlines(True)
    a,b=edit["symbols"]
    assert (a,b) in PAIRS and len(a)==len(b)
    for (line,col),u,v in zip(edit["at"],(a,b),(b,a),strict=True):
        text=lines[line-1]
        if text[col:col+len(u)]!=u:
            raise ValueError("operator site")
        lines[line-1]=text[:col]+v+text[col+len(u):]
    return "".join(lines)


def skeleton(src):
    tree=ast.parse(src)
    for node in ast.walk(tree):
        if type(node)==ast.Name and node.id in ("min","max"):
            node.id="extreme"
        if type(node) in (ast.BinOp,ast.AugAssign):
            node.op=ast.Add()
        if type(node)==ast.Compare:
            node.ops=[ast.Eq()for _ in node.ops]
    return ast.dump(tree,include_attributes=True)


def variants(src):
    base=skeleton(src)
    for edit in operators(src):
        alt=swap(src,edit)
        try:
            shape=skeleton(alt)
        except SyntaxError:
            continue
        if base==shape:
            yield edit,alt


def matches(before,after):
    """Require the original answer as well as the input multiset to be uninformative."""
    pairs=defaultdict(lambda:[[],[]])
    for x in sorted(before.keys() & after.keys()):
        a,b=before[x],after[x]
        if type(a)!=int or type(b)!=int or not (0<=a<=9 and 0<=b<=9):
            continue
        key=(tuple(sorted(x)),tuple(i<0 for i in x),a)
        pairs[key][a!=b].append((x,b))
    for (_,_,a),(quiet,live) in pairs.items():
        for (x,_),(y,b) in itertools.product(quiet,live):
            yield dict(quiet=list(x),live=list(y),base=a,change=b)
