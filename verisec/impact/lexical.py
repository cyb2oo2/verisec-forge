"""Fixed nearest-neighbor comparators. No third-party source text in the published features."""
from endpoints import *
import re
from collections import Counter


def features(src,alt):
    def tokens(s):
        return re.findall(r"[a-zA-Z_][a-zA-Z_0-9]*|\d+|>=|<=|==|!=|\+=|-=|\*=|\S",s)
    a,b=tokens(src),tokens(alt)
    require(len(a)==len(b),"lexical alignment")
    d=Counter()
    for j,seq in enumerate((a,b)):
        for n in (1,2,3):
            for i in range(len(seq)-n+1):
                d[sha([j,seq[i:i+n]])[:14]]+=1
        for k,(x,y)in enumerate(zip(a,b)):
            if x!=y:
                d[sha(["edit",j,seq[max(0,k-3):k+4]])[:14]]+=4
    return dict(d)


def numbers(x):
    z=Counter()
    for i,a in enumerate(x):
        z[f"v{i}={a}"]+=1
        z[f"sign{i}={(a>0)-(a<0)}"]+=1
        z[f"n{a}"]+=1
        for j,b in enumerate(x[:i]):
            z[f"c{j}{i}={(a>b)-(a<b)}"]+=1
    return z


def cosine(a,b):
    dot=lambda x,y:sum(i*y.get(k,0)for k,i in x.items())
    return dot(a,b)/math.sqrt(dot(a,a)*dot(b,b))


def mode(xs):
    c=Counter(xs)
    return min(c,key=lambda a:(-c[a],a))


def fit(panel,truth,feats):
    out={"input":{},"static":{}}
    sim={(k,h):cosine(feats[k],feats[h]) for k in feats for h in feats}
    for split in ("matched","pool"):
        rows={}
        for s in panel["selected"]:
            from panel import rows as items
            for case,i,x,views in items(s):
                if (split=="pool")!=(len(views)==1):
                    continue
                k=key(case,i,"full",0)
                rows[k]=s["cohort"],s["unit"],numbers(x)
        folds={g:sorted(k for k,(c,*_)in rows.items() if c!=g)for g in "AB"}
        for k,(g,u,vals)in rows.items():
            scores={t:cosine(vals,rows[t][2])for t in folds[g]}
            for view in out:
                def criterion(t):
                    score=scores[t]
                    if view=="static":
                        score+=sim[u,rows[t][1]]
                    return -score,t
                near=sorted(folds[g],key=criterion)[:8]
                require(len(near)==8 and all(rows[t][0]!=g for t in near),"neighbors")
                y=[truth[t]["before"]for t in near]
                z=[truth[t]["after"]for t in near]
                pred=[mode(y+z)]*2 if view=="input" else [mode(y),mode(z)]
                out[view][k]=dict(pred=pred,risk=sum(a!=b for a,b in zip(y,z))/8)
    return out


def featurize(p,calls):
    require(sha(calls)==read("manifest.json")["packet"],"packet")
    return {s["unit"]:features(*[calls[key(s["tag"],0,"full",j)][0]for j in range(2)])for s in p["selected"]}


if __name__=="__main__":
    p=read("panel.json")
    calls=read(Path(sys.argv[1]).resolve()/"packet.json")
    z=featurize(p,calls)
    if "--check" in sys.argv:
        require(z==read("features.json"),"feature drift")
    else:
        save("features.json",z)
    print(len(z),"projects")
