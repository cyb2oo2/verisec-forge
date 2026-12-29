"""Finite version spaces for the old-only and retrospective disclosure conditions."""
from collections import Counter
from math import log2,fsum
from itertools import combinations
from functools import lru_cache
from utils import sha,encode,require,read,Path,json,re
from replay import OPS,PROJECTS

SEED=71463
CLOSED="closed"
OLD="old"
TARGETS=(1,2)


def guards(a):
    x=a[0]
    return {
        "options":len(a)>1,
        "object":any(isinstance(v,dict) for v in a),
        "string":isinstance(x,str),
        "negative":type(x) in (int,float) and x<0,
        "fraction":type(x) is float and not x.is_integer(),
        "small":type(x) in (int,float) and abs(x)<1,
        "nonascii":isinstance(x,str) and not x.isascii(),
        "separator":isinstance(x,str) and bool(re.search(r"[\s_.-]",x)),
        "short":isinstance(x,str) and len(x)<=3,
        "digit":isinstance(x,str) and bool(re.search("[0-9]",x))}


def key(x):
    return encode(x["value"]).decode() if x["ok"] else None


def receipt(v):
    return encode(v).decode()


def pending(folder):
    f=Path(folder)/"pending.json"
    d=json.loads(f.read_bytes()) if f.exists() else {s:read(s+".json") for s in ("views","replays","answers")}
    from replay import untimed
    for s,h in read("observations.digest.json").items():
        require(sha(untimed(d[s]) if s=="replays" else d[s])==h,s)
    return d


class Panel:
    def __init__(self,k,d):
        self.k=k
        self.p=p=PROJECTS[k]
        self.inputs=[c["args"] for c in p["calls"]]
        self.menu=tuple(range(3,len(p["calls"])))
        self.info=d["views"][k]
        self.y=tuple(map(receipt,d["answers"][k]))
        self.rows={s:{o:tuple(map(key,v)) for o,v in d["replays"][k][s]["rows"].items()}
                   for s in ("base","change")}
        self.old=self.rows["base"]["identity"]
        self.new=self.rows["change"]["identity"]
        self.reason=[]
        if self.new!=self.y:self.reason.append("later assertion mismatch")
        if any(self.old[i]!=self.y[i] for i,t in enumerate(p["calls"]) if t["source"]=="old"):
            self.reason.append("shared assertion mismatch")
        if any(self.old[i] is None for i in TARGETS):self.reason.append("nonordinary earlier target")
        self.eligible=not self.reason

    def bank(self,mode=CLOSED,ops=None):
        require(mode in (OLD,CLOSED),mode)
        if ops is None:ops=tuple(OPS)
        d={}
        for s in (("base","change") if mode==CLOSED else ("base",)):
            for name in ("identity",*ops):
                d[s+"/"+name]=self.rows[s][name]
        if mode==CLOSED:
            regions=[guards(x) for x in self.inputs]
            for name in regions[0]:
                for polarity in (False,True):
                    d["scope/"+name+"/"+str(int(polarity))]=tuple(
                        (self.new if row[name]==polarity else self.old)[i] for i,row in enumerate(regions))
        return {a:v for a,v in d.items() if v[0]==self.y[0]}

    def space(self,t,mode=CLOSED,ops=None):
        # Project only onto the target and observable questions. The other
        # held-out target must not affect multiplicities, sorting or distances.
        return Space(self,t,self.bank(mode,ops))


class Space:
    def __init__(self,p,t,bank):
        self.p=p
        self.t=t
        self.menu=p.menu
        self.axes=(t,*self.menu)
        self.labels={j:{} for j in self.axes}
        for j in self.axes:
            answers=set(row[j] for row in bank.values())|{p.old[j]}
            vals=sorted(answers,key=lambda x:sha([SEED,p.k,j,x]))
            self.labels[j]={x:i for i,x in enumerate(vals)}
        unique={}
        for name,v in bank.items():
            z=tuple(self.labels[j][v[j]] for j in self.axes)
            unique.setdefault(z,[]).append(name)
        self.rows=tuple(sorted(unique,key=lambda a:sha(["order",SEED,p.k,t,a])))
        self.names=[unique[z] for z in self.rows]
        self.values={q:{i:x for x,i in d.items()} for q,d in self.labels.items()}
        self.population=tuple(range(len(self.rows)))
        self.cols={j:i for i,j in enumerate(self.axes)}

    def at(self,i,q):
        return self.rows[i][self.cols[q]]

    def response(self,q):
        require(q in self.menu,"attempt to buy a held-out example")
        return self.labels[q].get(self.p.y[q],-1)

    def survivors(self,asked):
        require(set(asked)<=set(self.menu) and len(asked)==len(set(asked)),"bad query")
        return tuple(i for i in self.population if all(self.at(i,q)==self.response(q) for q in asked))

    def outcomes(self,left):
        return {self.values[self.t][self.at(i,self.t)] for i in left}

    def verdict(self,left):
        values=self.outcomes(left)
        if len(values)!=1:return "defer"
        v=next(iter(values))
        if v is None:return "defer"
        return "pass" if v==self.p.old[self.t] else "alarm"

    def certificate(self):
        for n in range(len(self.menu)+1):
            paths=[list(path) for path in combinations(self.menu,n)
                   if self.outcomes(self.survivors(path))=={self.p.y[self.t]}]
            if paths:return dict(minimum=n,paths=paths)
        return dict(minimum=None,paths=[])

    def split(self,left,q):
        groups={}
        for i in left:
            groups.setdefault(self.at(i,q),[]).append(i)
        return [tuple(g) for g in groups.values()]

    def entropy(self,left,q):
        if not left:return 0.
        return fsum(-len(g)/len(left)*log2(len(g)/len(left)) for g in self.split(left,q))

    def information(self,left,q):
        if not left:return 0.
        h=self.entropy(left,self.t)
        return h-fsum(len(g)/len(left)*self.entropy(g,self.t) for g in self.split(left,q))

    def optimal(self,left,options,budget):
        # Number of uniformly weighted rows resolved correctly after an optimal
        # adaptive policy. Does not condition on the hidden developer answers.
        def count(ls,qs,b):
            if b==0:
                return len(ls) if self.verdict(ls)!="defer" else 0
            return max(value(ls,qs,b,q) for q in qs)
        def value(ls,qs,b,q):
            rest=tuple(i for i in qs if i!=q)
            return sum(count(g,rest,b-1) for g in self.split(ls,q))
        return {q:value(left,options,budget,q) for q in options}


def lexical(x):
    s=receipt(x).lower()
    return Counter(re.findall(r"[^\W_]+",s)+[s[i:i+2] for i in range(len(s)-1)])


def similarity(x,y):
    a,b=lexical(x),lexical(y)
    return 2*sum((a&b).values())/max(1,sum(a.values())+sum(b.values()))


def structural(x,y):
    g,h=guards(x),guards(y)
    return sum(g[v]==h[v] for v in g)+2*(len(x)==len(y))+sum(type(a)==type(b) for a,b in zip(x,y))


def choose(space,policy,asked):
    left=space.survivors(asked)
    options=tuple(q for q in space.menu if q not in asked)
    inputs=space.p.inputs
    t=inputs[space.t]
    optimum=space.optimal(left,options,2-len(asked)) if policy=="plan" else {}
    def rank(q):
        sim=similarity(t,inputs[q])
        geo=structural(t,inputs[q])
        gain=round(space.information(left,q),10)
        entropy=round(space.entropy(left,q),10)
        vals={"lex":(sim,),"shape":(geo,sim),"entropy":(entropy,geo,sim),
              "gain":(gain,entropy,geo,sim),"plan":(optimum.get(q),gain,entropy,geo,sim)}
        return (*vals[policy],sha([SEED,space.p.k,q]))
    return max(options,key=rank)


def path(space,policy):
    first=choose(space,policy,())
    return [first,choose(space,policy,(first,))]
