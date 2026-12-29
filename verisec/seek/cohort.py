"""Select by source, owner and historical behavior. Never consult current-snapshot outputs."""
from domain import *
from native import errors
from archive import git,directory
import sys

def excluded(p):
    fn=p["fn"].lower().replace("_","")
    return not re.search("sort|bubble|insertion|insert|quick|selection|gnome|cocktail",fn) or bool(re.search(
        "sortdesc|minheapsort|check|topo|verify|sift|issorted|isasc|partial|partition|step|countinversions|buildheap|heapify|^merge$|combine|descending|orderdesc|sortmax|sortmin|sortby",fn))

def choose(scan,past):
    positive=[]
    negative=[]
    current=[]
    log={}
    for r,z in scan.items():
        for p in z["items"]:
            k=ident(p)
            if excluded(p):log[k]="scope";continue
            if z["forward"]:
                current.append(p)
                log[k]="eligible current"
                continue
            a,b=[errors(past[p[s]["body"]]) for s in ("old","new")]
            if a is None or b is None:log[k]="unsupported";continue
            if b:log[k]="child mismatch";continue
            if a:
                positive.append((not p["repair"],len(a),k,p))
                log[k]="message fix" if p["repair"] else "inferred"
            else:
                negative.append(p)
                log[k]="equivalent"
    assigned={}
    taken=set()
    owners=set()
    def add(p,what):
        bodies={p[f]["body"] for f in ("old","new") if f in p}
        if taken&bodies or owner(p["repo"]) in owners:return False
        owners.add(owner(p["repo"]))
        taken.update(bodies)
        assigned[ident(p)]=(p,what)
        return True
    for j,(_,_,k,p) in enumerate(sorted(positive)):
        if len(assigned)>=12:break
        add(p,log[k])
    for pp,label in [(negative,"equivalent"),(current,"current")]:
        n=0
        for p in sorted(pp,key=lambda x:(rank(x["repo"]),sha([x["repo"],x["fn"],x["file"]]),ident(x))):
            if n>=12:break
            if add(p,label):n+=1
    folds={}
    for kind in [("message fix","inferred"),("equivalent",)]:
        seq=[(rank(p["repo"]),k) for k,(p,label) in assigned.items() if label in kind]
        for j,(_,k) in enumerate(sorted(seq)):folds[k]="main" if j%2 else "confirm"
    return assigned,folds,log

def pack(d):
    scan=json.loads((d/"scan.json").read_bytes())
    past=json.loads((d/"past.json").read_bytes())
    selected,folds,log=choose(scan,past)
    frame={}
    packet={}
    answers={}
    for k,(p,label) in selected.items():
        body=p["old"]
        frame[k]=q={z:v for z,v in p.items() if z not in ("old","new")}
        q.update(role=label,group=folds.get(k,"current"),parent=body["body"],line=body['line'],returns=body["returns"])
        packet[k]=dict(source=body["code"],returns=body["returns"])
        if "new" in p:
            q["child"]=p["new"]["body"]
            q["title"]=git("-C",directory(d,p["repo"]),"log","-1","--format=%s",p["c"]).decode("utf8","replace").rstrip("\r\n")
            require(sha(q["title"])==p["subject"],"subject")
            answers[k]=[past[p[s]["body"]] for s in ("old","new")]
    return frame,packet,answers,log

if __name__=="__main__":
    d=Path(sys.argv[1])
    frame,packet,answers,log=pack(d)
    for k,q in frame.items():
        print(k,q["repo"],q["fn"],q["role"],q["group"],q.get("title","")[:28])
    if "--seal" in sys.argv:
        require(not (ROOT/"frame.json").exists(),"exists")
        scan=json.loads((d/"scan.json").read_bytes())
        save("frame.json",frame)
        save("screen.json",dict(primary=json.loads((d/"tips.json").read_bytes()),extra=json.loads((d/"extra.json").read_bytes()),
            rows=log,scanned={r:[v.get("n"),len(v["items"])] for r,v in scan.items()},packet=sha(packet),past=sha(answers)))
        (d/"packet.json").write_bytes(encode(packet))
        (d/"hidden.json").write_bytes(encode(answers))
