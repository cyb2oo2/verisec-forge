"""Construct new independent chats. No labels or cohort tags in the inference file."""
import ast
from rules import *

SYSTEM="Follow the question and keep your answer brief."
REQUEST="Give only the integer."


def program(src,b,mask,order):
    if mask=="base":
        return src
    mod=ast.parse(src)
    left,right=slots(b,mask,order)
    require(not any(isinstance(n,ast.Name) and n.id=="aux" for n in ast.walk(mod)),"local")
    mod.body[0].body.insert(0,ast.parse(f"aux = ({left}, {right})").body[0])
    return ast.unparse(mod)


def question(src,x):
    return f"Python function\n{src}\n\nWhat integer does evaluate({x}) return? {REQUEST}"


def controls():
    for i in range(20):
        y=(i*3+7)%10
        yield "copy",i,f"Record {i+1} contains the number {y}. Copy that number. {REQUEST}",y
        if i<10:
            u=(2*i+1)%(y+1)
            expr=f"{u} + {y-u}"
        else:
            u=(i*5+1)%(10-y)
            expr=f"{y+u} - {u}"
        yield "math",i,f"Calculate {expr}. {REQUEST}",y
        d=(y+1+i%8)%10
        code=f"def evaluate(items):\n    u = {d if i<10 else y}\n    {'u' if i<10 else 'v'} = {y if i<10 else d}\n    return u"
        yield "write",i,question(code,[]),y


def build(panel,units):
    packet,rows={},{}
    def add(k,prompt,y,**info):
        require(k not in packet,"key")
        packet[k]=prompt
        rows[k]=dict(answer=y,digest=sha(prompt),**info)
    for task,i,text,y in controls():
        add(sha(["control",task,i])[:16],text,y,task=task)
    for sel in panel["selected"]:
        k=sel["unit"]
        src=units[k]["code"]
        require(sha(src)==panel["roster"][k]["view"],"pin")
        for b in sel["blocks"]:
            for side,mask,order in variants(b):
                text=question(program(src,b,mask,order),b["inputs"][side])
                add(codeid(b,side,mask,order),text,b["answers"][side],task="base" if mask=="base" else "cross",
                    unit=k,cohort=sel["cohort"],block=b["id"],side=side,mask=mask,order=order,foil=b["answers"][1-side])
    require(len(packet)==len(set(packet.values())),"duplicate question")
    return packet,rows


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    p,pool=read("panel.json"),read(d/"pool.json")
    units={s["unit"]:pool[s["unit"]]for s in p["selected"]}
    packet,rows=build(p,units)
    print(len(packet),Counter(r["task"] for r in rows.values()))
    if "--save" in sys.argv:
        save(d/"selected.json",units)
        save(d/"packet.json",packet)
        save("questions.json",rows)
        save("packet.lock.json",dict(packet=sha(packet)))
