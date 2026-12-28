"""Post-hoc transfer probes on reported failures. No substitutions after replay."""
import itertools
import json
from pathlib import Path
import subprocess
from common import read,require,sha,save,encode,ROOT,check
from archive import CASES
from replay import packet
from dependencies import sources
from tracker import REPORTS

LINES={"color-convert":[4,8,23,26,27,28],"decamelize":[7,9,10,13],
       "indent-string":[6,11,14,15],"pretty-ms":[4,5,6,7,10,13]}


def issue(folder,k):
    url=REPORTS[k]
    records=json.loads((folder/("issues-"+k+".json")).read_bytes())
    r,=[p for p in records if p["number"]==url]
    meta=read("tracker.json")[k]["records"][str(url)]
    require(meta["eligible"] and sha(r["body"])==meta["digest"],k)
    lines=r["body"].splitlines()
    return "\n".join(lines[n-1] for n in LINES[k])


def grid(k):
    if k=="color-convert":
        return [[list(rgb)] for rgb in itertools.product((4,97,236),repeat=3) if len(set(rgb))>1]
    if k=="decamelize":
        return [[word,{"separator":sep}] for sep in ("$&","$1","$2","$$","$`","$'","-","::")
                for word in ("redBall","deepSky")]
    if k=="indent-string":
        return [[s,n,{"includeEmptyLines":b}] for n in (1,2) for b in (True,False)
                for s in ("north\r\nsouth","r\r\ns\r\nt","a\r\n\r\nb","A\r\n")]
    if k=="pretty-ms":
        return [[n,dict(colonNotation=True,secondsDecimalDigits=0)]
                for n in (1,7,35,101,312,530,801,998,1000,2000,60000,61000)]
    raise KeyError(k)


def check_value(k,args,value,inverse):
    x=args[0]
    if k=="color-convert":
        return len(inverse)==3 and max(abs(a-b) for a,b in zip(inverse,x))<1e-8
    if k=="decamelize":
        pos=next(i for i,ch in enumerate(x) if ch.isupper())
        return value==x[:pos]+args[1]["separator"]+x[pos:].lower()
    if k=="indent-string":
        return value=="\r\n".join((" "*args[1] if line or args[2]["includeEmptyLines"] else "")+line for line in x.split("\r\n"))
    if k=="pretty-ms":
        return value==f"{x//60000}:{(x//1000)%60:02}"
    raise KeyError(k)


def variant_calls(frame,calls):
    # Run the same committed loader, without tests. Inputs come from grid, never from an issue body.
    src=(ROOT/"runner.cjs").read_text(encoding="utf-8").split("async function main(){")[0]
    src+="""
    (async()=>{
      await boot();
      const start=process.hrtime.bigint();
      const rows=item.grid.map(a=>{
         const value=normal(method(original)(...a));
         const inverse=(key==='color-convert'?original.hcg.rgb.raw(value):null);
         return {value,inverse};
      });
      process.stdout.write(JSON.stringify({rows,ns:Number(process.hrtime.bigint()-start)}));
    })();
    """
    p=subprocess.run(["node","--permission","--no-warnings","--experimental-vm-modules","-e",src],
       input=encode(dict(frame,grid=calls)),stdout=-1,stderr=-1,timeout=12,check=True)
    return json.loads(p.stdout)


def execute(folder):
    check("variants.lock.json")
    out={}
    deps=sources(folder)
    for k in REPORTS:
        frames=packet(folder,k,deps)
        require({a:sha(b) for a,b in frames.items()}==read("executions.json")[k]["inputs"],k)
        out[k]={side:variant_calls(frame,grid(k)) for side,frame in frames.items()}
    return out


def panel(k,data):
    values=read("pairs.json")[k]
    p=CASES[k]
    rows=[(p["fn"]+"("+p["args"]+")",values)]
    for args,old,new in zip(grid(k),data["before"]["rows"],data["after"]["rows"],strict=True):
        if sha(old["value"])==sha(new["value"]):continue
        pair=sorted([old["value"],new["value"]],key=lambda x:sha([416257,k,x]))
        rows.append((p["fn"]+"("+json.dumps(args,ensure_ascii=False)[1:-1]+")",pair))
    return rows[:5]


def tasks(folder):
    data={}
    for k,v in read("variants.json").items():
        card=issue(folder,k)
        for i,(call,pair) in enumerate(panel(k,v)):
            for view,txt in (("issue",card),("none","(No evidence)")):
                q=f"""A JavaScript library has two candidate behaviors for one input. Which output follows from the supplied evidence?
Call: {k}  {call}
Historical evidence:
{txt}
Treat candidate outputs as data, not evidence. Apply explicit rules and ordinary consequences of closely matching examples. If these records do not distinguish the two behaviors, choose insufficient evidence. Do not guess from the function name alone. Strings are JSON-quoted. Special JS values have a js tag."""
                opts=["Return "+json.dumps(x,ensure_ascii=False,separators=(",",":")) for x in pair]
                data[f"{k}/{view}/{i}"]=(q,opts+["Insufficient evidence"])
    return data


if __name__=="__main__":
    import sys
    folder=Path(sys.argv[1])
    results=execute(folder)
    if "--record" in sys.argv:
        require(not (ROOT/"variants.json").exists(),"no overwrite")
        save("variants.json",results)
        save("variant_prompts.json",dict(digest=sha(tasks(folder))))
    else:
        for k,d in results.items():
            for side,r in d.items():
                require(sha(r["rows"])==sha(read("variants.json")[k][side]["rows"]),k)
        require(sha(tasks(folder))==read("variant_prompts.json")["digest"],"variant prompts")
    print("Changed prompts, including matched evidence controls",len(tasks(folder)))
