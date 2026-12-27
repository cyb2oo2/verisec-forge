"""Prompt compiler. Keys used by the scorer never appear in model input."""
from collections import Counter
import random
import re
from common import read,sha,require

KEYS=["pass","fail","missing","conflict"]
WORDS={"pass":"Conforms to the requirements","fail":"Violates the requirements",
       "missing":"Abstain: no applicable requirement","conflict":"Abstain: incompatible requirements",
       "eq":"Equal results","ne":"Different results","off":"Does not apply to this edit"}
POLICY={"eq":"the returned value must stay the same as the baseline",
        "ne":"the returned value must differ from the baseline"}
TAGS=["Blue","Gold"]
SYSTEM="You are checking a software contract. Answer with exactly one option letter."
TITLE="Execution record. The two edits are independent changes to the baseline input.\n"
NOTICE=("Both sources have equal authority. Only LIVE entries govern the named edit. "
        "Ignore OLD entries and obligations for the other edit. There is no default. "
        "If no live obligation applies, abstain for missing evidence. If live obligations disagree, abstain for conflict.\n")

def rng(*parts):
    return random.Random(sha([SEED,*parts]))
SEED=read("seed.json")["seed"]

def partition():
    names=sorted(read("projects.json"))
    rng("partition").shuffle(names)
    return {"main":names[:16],"confirmation":names[16:]}

def placement(k,f):
    group=next(g for g,ks in partition().items() if k in ks)
    projects=partition()[group][:]
    rng("tag-class",group).shuffle(projects)
    first_equal=projects.index(k)%2==0
    values=read("observed.json")[k]["values"]
    indices=[1,2] if first_equal==(values[0]==values[1]) else [2,1]
    display=TAGS[:]
    rng("edits",k,f).shuffle(display)
    effect=["eq","ne"]
    rng("effect",k,f).shuffle(effect)
    sources=["North","South"]
    rng("sources",k,f).shuffle(sources)
    live_first={s:rng("line",k,f,s).choice([True,False]) for s in sources}
    return dict(group=group,index=dict(zip(TAGS,indices)),display=display,
        meaning=dict(zip(("North","South"),effect)),sources=sources,live_first=live_first)

def clause(layout,source,tag):
    other=next(t for t in TAGS if t!=tag)
    lines=[f"LIVE for {tag}",f"OLD for {other}"]
    if not layout["live_first"][source]:
        lines.reverse()
    return f"{source} policy: "+", ".join(lines)+". For its scoped edit, "+POLICY[layout["meaning"][source]]+"."

def active_tag(condition,relation,focus,other):
    return focus if condition=="conflict" or condition==relation else other

def panel(k,lay,order,record,body=None):
    observed=read("observed.json")[k]
    txt=""
    if body is not None:
        txt="Python implementation (helpers and standard imports available):\n"+body+"\n"
    txt+=TITLE
    positions=[("Baseline",0)]+[(a,lay["index"][a]) for a in (lay["display"][::1 if order==0 else -1])]
    for tag,i in positions:
        txt+=tag+": "+observed["calls"][i]
        if record:
            txt+=" -> "+repr(observed["values"][i])
        txt+="\n"
    # Lossless Python string escapes for every model. One tokenizer cannot
    # round-trip a literal accented character in a Python string.
    return txt.encode("ascii","backslashreplace").decode("ascii")

def input_text(question,choices):
    return question+"\n"+"\n".join(f"{chr(65+i)}. {WORDS[q]}" for i,q in enumerate(choices))+"\nWhich letter?"

def placements(opts):
    return [opts[j:]+opts[:j] for j in range(len(opts))]

def corpus(bodies):
    data={}
    def add(tag,question,options,position_key):
        shuffled=list(options)
        rng("choices",position_key).shuffle(shuffled)
        require(tag not in data,tag)
        data[tag]=(question,shuffled)
    for group,projects in partition().items():
        for k in projects:
            for focus in TAGS:
                lay=placement(k,focus)
                other=next(t for t in TAGS if t!=focus)
                for order in [0,1]:
                    key=f"{k}/{focus}/{order}/"
                    pos=f"{k}/{focus}/"
                    focus_line=f"Evaluate ONLY the {focus} edit against the baseline. "
                    visible=panel(k,lay,order,True,bodies[k])
                    comparisons=panel(k,lay,order,True)
                    add(key+"obs",comparisons+focus_line+"Compare their two recorded return values.",
                        ["eq","ne"],pos+"obs")
                    for s in lay["sources"]:
                        for tag in TAGS:
                            q=clause(lay,s,tag)+f"\nOnly LIVE entries count. For the {focus} edit, which constraint does this source impose on the return value relative to the baseline?"
                            # A single evidence-only query is shared across both record orders.
                            if order==0:
                                add(pos+"scope/"+s+"/"+tag,q,["eq","ne","off"],pos+"scope/"+s)
                    bags=[]
                    for cond in ["eq","ne","missing","conflict"]:
                        lines=[clause(lay,s,active_tag(cond,lay["meaning"][s],focus,other)) for s in lay["sources"]]
                        policy=NOTICE+"\n".join(lines)+"\n"+focus_line+"What is the verdict?"
                        for view in (["full","code","blind"] if cond in ("eq","ne") else ["full"]):
                            record=visible if view=="full" else panel(k,lay,order,False,bodies[k] if view=="code" else None)
                            if view=="full":
                                bags.append(Counter(re.findall(r"\w+|[^\w\s]",record+policy)))
                            add(key+view+"/"+cond,record+policy,KEYS,pos+"direct")
                        if cond in ("eq","ne"):
                            q=visible+f"Requirement for {focus}: "+POLICY[cond]+".\n"+focus_line+"What is the verdict?"
                            add(key+"simple/"+cond,q,KEYS[:2],pos+"simple")
                    require(len(bags)==4 and all(b==bags[0] for b in bags),"lexical leakage")
    return data
