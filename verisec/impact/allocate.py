"""Select structurally distinct projects, non-equivalent edits and disjoint test inputs."""
from cohort import *


def shuffled(n,seed):
    # Keep signature and final return in place. Move every other line cyclically.
    require(n>=4,"too short")
    k=1+int(seed[:6],16)%(n-3)
    return [0,*range(1+k,n-1),*range(1,1+k),n-1]


def choose(pairs,used,n,seed):
    chosen=[]
    taken=used.copy()
    diversity=Counter()
    for _ in range(n):
        best=None
        for x in pairs:
            if tuple(x["live"]) in taken or tuple(x["quiet"])in taken:
                continue
            key=(diversity["direction",x["base"]<x["change"]],diversity["a",x["base"]],
                 diversity["b",x["change"]],sha([seed,x]))
            if best is None or key<best[0]:
                best=key,x
        if best is None:
            return []
        z=best[1]
        diversity["direction",z["base"]<z["change"]]+=1
        diversity["a",z["base"]]+=1
        diversity["b",z["change"]]+=1
        taken.update(tuple(z[t])for t in ("live","quiet"))
        chosen.append(z)
    return chosen


def allocate(roster,candidates,n=4,goal=20,cap=6):
    frame_map=frame()
    grouped=defaultdict(list)
    for tag,c in candidates.items():
        row=roster[c["unit"]]
        if len(c["pairs"])>=n:
            grouped[frame_map[row["repo"]],row["family"]].append(tag)
    h=Counter()
    cnt=Counter()
    selected=[]
    used=set()
    consumed=set()
    def info(tag):
        c=candidates[tag]
        r=roster[c["unit"]]
        a=r["attempts"][c["idx"]]
        return {owner(r["repo"]),r["shape"],a["out"],a["code"]}
    for step in range(cap):
        for g,f in sorted(grouped,key=lambda k:(len(grouped[k]),sha([step,k]))):
            if cnt[g]>=goal:
                continue
            for tag in sorted(grouped[g,f],key=lambda t:sha(["impact-v1",t])):
                if info(tag)&consumed:
                    continue
                c=candidates[tag]
                cases=choose(c["pairs"],used,n,tag)
                if not cases:
                    continue
                blocks=[]
                for ix,p in enumerate(cases):
                    bid=sha([tag,ix,p])[:14]
                    order=int(sha(["coin",bid])[:6],16)%2
                    inputs=[p["live"],p["quiet"]][::1-2*order]
                    blocks.append(dict(id=bid,inputs=inputs,live=order,base=p["base"],change=p["change"]))
                    used.update(map(tuple,inputs))
                selected.append(dict(tag=tag,unit=c["unit"],idx=c["idx"],cohort=g,blocks=blocks,format=c["format"]))
                h[g,f]+=1
                cnt[g]+=1
                consumed.update(info(tag))
                break
    return selected


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    r=read(d/"roster.json")
    c=read(d/"compatible.json")
    for n in (4,6):
        for cap in (4,6,8):
            a=allocate(r,c,n=n,goal=24,cap=cap)
            print(n,cap,Counter(s["cohort"]for s in a),Counter(r[s["unit"]]["family"]for s in a))
