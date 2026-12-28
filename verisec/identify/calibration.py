"""One-bit distinctions generated from anonymous values alone. No revision information."""
import json
from math import isfinite
from common import read,require,sha,save
from tasks import query,MODELS,means


def literal(x):
    return json.dumps(x,ensure_ascii=False,separators=(",",":"))


def kind(x):
    if isinstance(x,dict) and "js" in x:return x["js"]
    return {str:"string",type(None):"null",bool:"boolean",int:"number",float:"number",list:"array",dict:"object"}[type(x)]


def separator(a,b,path=()):
    require(sha(a)!=sha(b),"identical inputs")
    if kind(a)!=kind(b):
        return dict(path=path,op="kind",ref=min(kind(a),kind(b)))
    if kind(a)=="number":
        v=(a+b)/2
        require(isfinite(v),"finite")
        if min(a,b)<v<max(a,b):return dict(path=path,op="lt",ref=v)
    if isinstance(a,(list,str)):
        if len(a)!=len(b):return dict(path=path,op="length",ref=min(len(a),len(b)))
        for i,(x,y) in enumerate(zip(a,b)):
            if x!=y:
                if isinstance(a,str):return dict(path=path,op="char",ref=[i,min(x,y)])
                return separator(x,y,(*path,i))
    if isinstance(a,dict):
        if a.keys()!=b.keys():return dict(path=path,op="key",ref=sorted(a.keys()^b.keys())[0])
        for f in sorted(a):
            if a[f]!=b[f]:return separator(a[f],b[f],(*path,f))
    return dict(path=path,op="literal",ref=min([a,b],key=sha))


def holds(rule,value):
    for t in rule["path"]:value=value[t]
    op,b=rule["op"],rule["ref"]
    if op=="kind":return kind(value)==b
    if op=="lt":return value<b
    if op=="length":return len(value)<=b
    if op=="char":return value[b[0]]==b[1]
    if op=="key":return b in value
    if op=="literal":return value==b
    raise ValueError(op)


def statement(rule):
    a="the return value"+"".join("["+literal(i)+"]" for i in rule["path"])
    op,b=rule["op"],rule["ref"]
    if op=="kind":return f"the type of {a} is {b}"
    if op=="lt":return f"{a} is strictly less than {literal(b)}"
    if op=="length":return f"the length of {a} is at most {b}"
    if op=="char":return f"the character at zero-based index {b[0]} of {a} equals {literal(b[1])}"
    if op=="key":return f"{a} contains key {literal(b)}"
    return f"{a} equals {literal(b)}"


def contract(k,values):
    r=separator(*values)
    positive=[holds(r,v) for v in values]
    require(sum(positive)==1,k)
    return r,dict(yes=positive.index(True),no=positive.index(False),missing=2,conflict=2,left=0,right=1)


def tasks():
    data={}
    for k,values in read("pairs.json").items():
        r,_=contract(k,values)
        cases=dict(yes="The property is required to be true.",no="The property is required to be false.",
                   missing="The property has no required truth value.",
                   conflict="One active requirement demands true. An equally authoritative active requirement demands false.",
                   left="The only permitted return is "+literal(values[0])+".",
                   right="The only permitted return is "+literal(values[1])+".")
        for tag,text in cases.items():
            q=f"""Choose a return value using only the hypothetical contract for this exact call. Both candidates are possible before reading the contract. Ignore library conventions.
Call: {query(k)}
Property: {statement(r)}.
Contract: {text}
Indices start at 0. Strings are JSON-quoted. If no binding or conflicting requirements, answer insufficient evidence. Otherwise select the required return."""
            data[k+"/"+tag]=(q,["Return "+literal(v) for v in values]+["Insufficient evidence"])
    return data


def grade():
    out={}
    for m in MODELS:
        log=read("raw/"+m+"-calibration.json")["records"]
        examples={}
        for k,values in read("pairs.json").items():
            rule,gold=contract(k,values)
            pred={}
            for tag in gold:
                scores=means(log[k+"/"+tag]["scores"])
                pred[tag]=max(range(3),key=lambda j:scores[j])
            ok=[t for t in gold if gold[t]==pred[t]]
            examples[k]=dict(rule=rule,statement=statement(rule),gold=gold,pred=pred,correct=ok)
        def passed(*tags):
            return [k for k,v in examples.items() if set(tags)<=set(v["correct"])]
        out[m]=dict(cases=examples,switch=passed("yes","no"),copy=passed("left","right"),
                    missing=passed("missing"),conflict=passed("conflict"),
                    strict=passed("yes","no","missing","conflict"))
    return out
