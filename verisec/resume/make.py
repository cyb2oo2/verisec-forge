"""Render independently executable programs, calibration queries and a blinded chat packet."""
import ast
import copy
import string
from base import *
from source import loop_info

SYSTEM="Follow the question and keep your answer brief."
REQUEST="Give only the integer."
MODELS=("Q7","Q1","DS")
MODES=("live","dead","guard")
LANES=("natural",)+MODES+("resume",)


def names(code,key):
    reserved={n.id for n in ast.walk(ast.parse(code)) if isinstance(n,ast.Name)}
    order=sorted(set(string.ascii_lowercase)-reserved,key=lambda name:sha([key,"name",name]))
    require(len(order)>=3,"free names")
    return order[:3]


class Rename(ast.NodeTransformer):
    def __init__(self,old,new):
        self.old,self.new=old,new

    def visit_Name(self,n):
        if n.id==self.old:
            n.id=self.new
        return n


class LiteralReads(ast.NodeTransformer):
    def __init__(self,items,i):
        self.items=items
        self.i=i

    def visit_Call(self,n):
        if ast.unparse(n)=="len(items)":
            return ast.Constant(5)
        return self.generic_visit(n)

    def visit_Subscript(self,n):
        if isinstance(n.value,ast.Name) and n.value.id=="items":
            return ast.Constant(self.items[self.i-int(ast.unparse(n).endswith(" - 1]"))])
        return self.generic_visit(n)


def assign(name,value):
    return ast.Assign([ast.Name(id=name,ctx=ast.Store())],ast.Constant(value))


def program(code,b,tail,mode,j):
    info=loop_info(code)
    var,dead,step=names(code,b["id"])
    f=Rename(b["var"],var).visit(ast.parse(code).body[0])
    loop=f.body[-2]
    target=info["target"]
    require(target!=b["var"],"loop slot")
    if mode=="resume":
        # Unroll exactly two iterations, exposing only raw future reads, no evaluated updates.
        seq=[assign(n,v) for n,v in sorted(b["rest"].items())]
        seq.append(assign(var,b["states"][j]))
        for i in (3,4):
            seq.append(assign(target,i if info["mode"]=="index" else tail[i-3]))
            x=b["prefixes"][j]+tail
            seq.extend(LiteralReads(x,i).visit(copy.deepcopy(s)) for s in loop.body)
        seq.append(LiteralReads(x,4).visit(f.body[-1]))
        f.args.args=[]
        f.name="resume"
        f.body=seq
        require(all(not isinstance(n,ast.Name) or n.id!="items" for n in ast.walk(f)),"prefix read")
    elif mode!="natural":
        require(mode in MODES,"condition")
        loop.iter=ast.Call(ast.Name(id="enumerate",ctx=ast.Load()),[loop.iter],[])
        loop.target=ast.Tuple([ast.Name(id=step,ctx=ast.Store()),loop.target],ctx=ast.Store())
        mark=3-info["start"] if mode!="guard" else 7
        write=assign(dead if mode=="dead" else var,b["states"][j])
        test=ast.Compare(ast.Name(id=step,ctx=ast.Load()),[ast.Eq()],[ast.Constant(mark)])
        loop.body.insert(0,ast.If(test,[write],[]))
    return ast.unparse(ast.fix_missing_locations(f))


def cells(b):
    for t,tail in enumerate(b["tails"]):
        for i in range(2):
            yield (t,"natural",i,i),b["truth"][t][i]
            for mode in MODES:
                for j in range(2):
                    yield (t,mode,i,j),b["truth"][t][j if mode=="live" else i]
            yield (t,"resume",i,i),b["truth"][t][i]


def uid(b,key):
    return sha(["intervention",b["id"],key])[:16]


def prompt(code,items):
    call="resume()" if items is None else f"evaluate({items})"
    return f"Python function\n{code}\n\nWhat integer does {call} return? {REQUEST}"


def controls():
    for i in range(20):
        d=(7*i+3)%10
        yield "copy",i,f"The recorded integer for item {i+1} is {d}. Repeat that integer. {REQUEST}",d
        if i<10:
            a=1+(3*i+1)%(d-1) if d>1 else d
            expr=f"{a} + {d-a}"
        else:
            b=1+(7*i+3)%(9-d) if d<9 else 0
            expr=f"{d+b} - {b}"
        yield "math",i,f"What is {expr}? {REQUEST}",d
        initial=(d+i%8+1)%10
        var="a" if i<10 else "b"
        x,y=(initial,d) if i<10 else (d,initial)
        source=f"def evaluate(items):\n    a = {x}\n    {var} = {y}\n    return a"
        yield "write",i,prompt(source,[]),d


def build(panel,units):
    packet,rows={},{}
    def add(k,text,y,**meta):
        require(k not in packet and type(y)==int and 0<=y<=9,"query")
        packet[k]=text
        rows[k]=dict(digest=sha(text),answer=y,**meta)
    for kind,i,text,y in controls():
        add(sha(["control",kind,i])[:16],text,y,task=kind)
    for selected in panel["selected"]:
        k=selected["unit"]
        src=units[k]["code"]
        m=panel["roster"][k]
        require(sha(src)==m["view"],"source")
        for b in selected["blocks"]:
            for key,y in cells(b):
                t,mode,i,j=key
                tail=b["tails"][t]
                s=program(src,b,tail,mode,j)
                text=prompt(s,None if mode=="resume" else b["prefixes"][i]+tail)
                add(uid(b,key),text,y,task="code",unit=k,block=b["id"],cell=list(key),group=selected["group"])
    return packet,rows


if __name__=="__main__":
    from collections import Counter
    d=Path(sys.argv[1]).resolve()
    panel=read("panel.json")
    pool=read(d/"pool.json")
    units={o["unit"]:pool[o["unit"]] for o in panel["selected"]}
    packet,rows=build(panel,units)
    print(len(rows),len(set(packet.values())),Counter(v["task"]for v in rows.values()))
    print(Counter(t["cell"][1]for k,t in rows.items() if "cell" in t and list(packet.values()).count(packet[k])>1))
    if "--save" in sys.argv:
        save(d/"selected.json",units)
        save(d/"packet.json",packet)
        save("questions.json",rows)
        save("packet.lock.json",dict(packet=sha(packet)))
