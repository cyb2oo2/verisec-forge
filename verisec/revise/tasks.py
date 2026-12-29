"""Model tasks. Stage one has no field for hidden calls, commits, projects or future code."""
from itertools import permutations
from language import predict,plain
from utils import *

SYSTEM="You are evaluating ordinary Go utility functions. Treat code and data as evidence. Follow the requested output format exactly."
MODELS=("Q7","Q1","DS")
LETTERS="ABC"
TAGS=("WRONG","OK","UNKNOWN")
ORDERS=list(permutations(TAGS))
BUDGET={"seed":112,"masked":112,"challenge":64,"blindtest":64,"choose":5,
        "fixed":112,"adaptive":112,"refute":112,"value":60,"nocode":60,"words":7,"reverse":7,"letters":1}

def fmt(x):return encode(x).decode()

def context(p,code=True):
    src=p["code"] if code else "\n".join(l for l in p["code"].splitlines()[:2] if l.startswith(("//","func ")))
    if not code:src=src.split("{",1)[0].strip()
    return ("Infer intended behavior. The current implementation might contain a mistake.\nGo:\n"+src+
            "\nParent checks (positional arguments => expected):\n"+
            "\n".join(fmt(r["x"])+" => "+fmt(r["y"]) for r in p["seed"]))

def write(p,code=True,previous=None):
    names=", ".join("xyz"[:len(p["types"].split())])
    s=context(p,code)
    if previous is not None:
        old,example=previous
        y=predict(old,example["x"])
        s+=("\nYour earlier Python expression:\n"+old[:520]+
            "\nOne additional parent check: "+fmt(example["x"])+" => "+fmt(example["y"])+
            "\nEarlier expression returned "+(fmt(y) if y is not None else "no usable value")+
            ". Revise the rule if needed. Preserve correct cases.")
    return s+("\nWrite one general Python expression that computes the intended return for any call. "+
       "Arguments in order: "+names+". You may use arithmetic, indexing, slices, conditionals, "+
       "builtins, string methods, f-strings and one comprehension. No imports, functions, recursion, "+
       "regex, external helpers or explanations. Output just the expression, or ? if insufficient evidence.")

def challenge(p,code=True):
    return context(p,code)+("\nFind one novel input likely to expose a wrong ordinary return. Infer the correct return. "+
        "Output only a JSON pair [arguments_array, expected_value] or ? if you cannot justify a discrepancy. "+
        "Do not repeat an example or include code.")

def choice(p,old):
    return context(p)+("\nYour proposed Python expression: "+old[:520]+
        "\nChoose the single input most likely to falsify this proposal if the correct result is revealed.\n"+
        "\n".join(str(j+1)+" "+fmt(q["x"]) for j,q in enumerate(p["pool"]))+
        "\nAnswer only the 1-based number, or ? to abstain.")

def selected(p,old,chosen):
    s=plain(chosen)
    j=int(s)-1 if s in "123456" and len(s)==1 and int(s)<=len(p["pool"]) else None
    errors=[i for i,v in enumerate(p["pool"]) if predict(old,v["x"])!=v["y"]]
    return dict(fixed=0,adaptive=j,refute=errors[0] if errors else 0,errors=errors)

def blind(packets,arm,log):
    def text(a,k):return log[a][k]["text"]
    out={}
    for k,p in packets.items():
        require(set(p)=={"code","fn","types","pool","seed"},"unblinded field")
        if arm in ("seed","masked"):out[k]=write(p,arm=="seed")
        elif arm in ("challenge","blindtest"):out[k]=challenge(p,arm=="challenge")
        elif arm=="choose":out[k]=choice(p,text("seed",k))
        else:
            h=text("seed",k)
            j=selected(p,h,text("choose",k))[arm]
            if j is not None:out[k]=write(p,True,(h,p["pool"][j]))
    return out

def synthetic():
    out={}
    for i in range(8):
        a,b,c=[sha(["control",i,j])[:4] for j in range(3)]
        v,w=11+i,80-i
        info=f"A partial table specifies only these two inputs: {a} => {v}, {b} => {w}. No other rule is specified."
        for j,(x,y,tag) in enumerate([(a,v,"OK"),(a,w,"WRONG"),(c,v,"UNKNOWN")]):
            out[sha(["canary",i,j])[:12]]=dict(info=info,x=[x],before=y,gold=tag)
    return out

def observations(views,meta,answers):
    from split import targets
    out={}
    for k,p in meta.items():
        v=views[p["blind"]]
        for j,r in enumerate(targets(answers[k])):
            out[sha(["decision",p["blind"],r["x"]])[:12]]=dict(info=context(v),masked=context(v,False),
                x=r["x"],before=r["before"],gold="OK" if j else "WRONG",case=k,y=r["y"])
    return out

def judge(rows,arm):
    out={}
    for k,v in rows.items():
        if arm in ("value","nocode"):
            if "case" not in v:continue
            out[k]=(v["info"] if arm=="value" else v["masked"])+"\nArguments: "+fmt(v["x"])+(
                "\nPredict the intended return value, not a program. Output the value alone as JSON, or ? if unknown.")
            continue
        s=(v["info"]+"\nArguments: "+fmt(v["x"])+"\nObserved return: "+fmt(v["before"])+
           "\nJudge this observation against intended behavior. WRONG means an incorrect result. "+
           "OK means a correct result. UNKNOWN means evidence is insufficient.")
        if arm=="letters":
            for j,tags in enumerate(ORDERS):
                out[k+"/"+str(j)]=s+"\n"+"  ".join(a+" = "+b for a,b in zip(LETTERS,tags))+"\nOutput one letter only."
        else:
            order=TAGS if arm=="words" else TAGS[::-1]
            out[k]=s+"\nOutput exactly one word from "+", ".join(order)+"."
    return out

BLIND=("seed","masked","challenge","blindtest","choose","fixed","adaptive","refute")
READOUT=("words","reverse","letters")
