"""Selectors and model-facing protocol. No outcomes are needed to construct these prompts."""
from functools import lru_cache
import importlib.util
from domain import *

spec=importlib.util.spec_from_file_location("prior_language",ROOT.parent/"revise"/"language.py")
lang=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lang)
MODELS=("Q7","Q1","DS")
ARMS=("code","masked","shuffled","random","boundary","static")
OUTSIDE=ARMS[3:]
SYMBOLS="012/OMB?"
ROUNDS=4
WIDTH=13
SYSTEM="You test basic integer sorting functions. Follow the requested output format exactly."
CONTRACT=("A call has one list x of 2 to 5 integers, each 0, 1 or 2. The required result must satisfy both clauses.\n"
          "[O] The list is in nondecreasing numerical order.\n[M] The list keeps exactly the original counts of each value.")
# Calibration data lie outside the scored domain.
CHECKS=[[2,0,1,1,0,2],[0,2,0,0,2,0],[1,1,1,1,1,1],[0,0,1,1,2,2],[2,2,1,1,0,0],[1,2,0,1,1,0]]
BOUNDARY=[[2,0],[2,2,1,0,0],[0,0,0,0,0],[0,2,0,2,0]]

def dec(x):
    return "".join(map(str,x))

def unpack(s):
    first,second,c=s.split("/")
    x,y=([int(z) for z in part] for part in (first,second))
    require(x in DOMAIN and len(x)==len(y) and set(y)<=set(range(3)) and c in ("O","M","B","?"),"proposal")
    return x,y,c

def mask(prefix,forced=None):
    if forced is not None:
        s=dec(forced)+"/"
        if len(prefix)<len(s):return s[len(prefix)]
    parts=prefix.split("/")
    if len(parts)==1:
        if len(prefix)<2:return "012"
        if len(prefix)<5:return "012/"
        return "/"
    if len(parts)==2:return "012" if len(parts[1])<len(parts[0]) else "/"
    return "OMB?" if len(parts)==3 and not parts[2] else "/"

def validate_wire(s,forced=None):
    require(len(s)==WIDTH,"width")
    stop=None
    for j,t in enumerate(s):
        require(t in mask(s[:j],forced),"grammar")
        if stop is None and t in "OMB?":stop=j+1
    require(stop,"citation")
    return unpack(s[:stop])

def signature(code):
    return code.split("{",1)[0].rstrip()

def visible(p,arm):
    s=p["source"]
    if arm=="masked":return signature(s)+" { /* body withheld */ }"
    if arm=="shuffled":
        head,*middle,tail=s.splitlines()
        return "\n".join([head,*sorted(middle,key=lambda l:sha(["line",l])),tail])
    return s

def context(p,arm):
    return ("Go implementation under test:\n"+visible(p,arm)+"\n"+
            ("Read the returned list." if p["returns"] else "Read the final in-place list.")+"\n"+CONTRACT)

def search(p,arm,earlier):
    return (context(p,arm)+"\nChoose a new input most likely to reveal a violation. "
            "Assume earlier inputs passed: "+json.dumps(earlier,separators=(",",":"))+
            ". Avoid repetitions. Predict the correct list, not a buggy output.\n"
            "Write input digits, slash, intended output digits, slash, support letter. "
            "O cites order, M cites counts, B cites both, ? abstains. "
            "Use no spaces, commas, or brackets. Output only this record.")

def one(p):
    return (context(p,"code")+"\nPropose one likely failing input, the correct output and the supporting clause. "
            "O cites order, M cites counts, B cites both. "
            "Output only a JSON triple [input_list,expected_list,letter] or ? to abstain.")

def free(s):
    try:
        x,y,c=lang.strict_json(s)
        require(type(x)==type(y)==list and all(type(i)==int for i in x+y),"list")
        require(type(c)==str and len(c)==1 and c in "OMB?","evidence")
        return unpack(dec(x)+"/"+dec(y)+"/"+c) if x in DOMAIN and y in DOMAIN else None
    except Exception:return None

def probe_rule(s,x):
    try:
        tree=lang.compile_rule(s,1)
        v=lang.execute_expr(tree,[list(x)])
        if type(v) is list and len(v)<=16 and all(type(t)==int for t in v):return v
    except Exception:pass
    return None

def gate(s):
    state=lang.status(s,1)
    outputs=[probe_rule(s,x) for x in CHECKS]
    failures=[j for j,(x,v) in enumerate(zip(CHECKS,outputs)) if not valid(x,v)]
    passed=not failures and state=="program"
    return dict(status=state,outputs=outputs,failures=failures,admit=passed)

def example(x):
    return str(x)+" => "+str(oracle(x))

def rule(p,first=None):
    stem=(context(p,"code")+"\nWrite a general rule for the intended return, including longer lists. "
          "Additional examples:\n"+"\n".join(example(x) for x in CHECKS[:2]))
    if first is not None:
        g=gate(first)
        j=g["failures"][0]
        stem+="\nFirst attempt: "+first[:480]+"\nFailed check: "+example(CHECKS[j])+". Your value: "+str(g["outputs"][j])+". Revise it once."
    return stem+"\nOutput only one pure Python expression returning a list from x. Builtins allowed. No imports, statements or explanation. Use ? if unsure."

@lru_cache(2048)
def features(i,kind):
    v=DOMAIN[i]
    n=len(v)
    f={("size",n),("parity",n%2),("keys",len(set(v))),("first",v[0]),("last",v[-1]),
       ("shape",v==sorted(v),v==sorted(v,reverse=True)),("equal-ends",v[0]==v[-1])}
    for j in range(n):
        f.add(("at",j,v[j]))
        for h in range(j):
            relation=(v[h]>v[j])-(v[h]<v[j])
            f.add(("pair",h,j,relation))
            if kind[0] and j==n-1:f.add(("edge",h,relation))
            if kind[1] and h==(j-1)//2:f.add(("tree",j,relation))
            if kind[2] and h<n//2<=j:f.add(("split",j-h,relation))
            if kind[3] and j==h+1:f.add(("neighbor",n-j,relation))
    return frozenset(f)

@lru_cache(64)
def diversity(kind):
    picked=[]
    covered=set()
    ties=[sha(["diversity",x]) for x in DOMAIN]
    for _ in range(ROUNDS):
        j=max((i for i in range(len(DOMAIN)) if i not in picked),
              key=lambda i:(len(features(i,kind)-covered),ties[i]))
        picked.append(j)
        covered.update(features(j,kind))
    return [DOMAIN[i] for i in picked]

def fixed(k,p):
    code=re.sub(r"\s+","",p["source"])
    kind=tuple(bool(re.search(pattern,code)) for pattern in
               (r"-1\b",r"\*2|2\*",r"/2|>>1",r"\[[^\]]*[-+]1\]"))
    return {"random":sorted(DOMAIN,key=lambda x:sha(["random-1",k,x]))[:ROUNDS],
            "static":diversity(kind),"boundary":BOUNDARY}
