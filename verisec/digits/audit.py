"""Portable display and scoring tool. Only the export path needs reconstructed sources."""
import argparse
from score import *
from packet import SYSTEM


def export(folder,dest):
    packets=read(folder.resolve()/"packet.json")
    require(sha(packets)==read("packet.lock.json")["packet"],"rebuild first")
    with dest.open("xb") as fp:
        for k,text in sorted(packets.items()):
            fp.write(encode(dict(id=k,system=SYSTEM,user=text))+b"\n")
    print(len(packets),"unlabeled chats written")


def load(lines,q):
    pred={}
    for line in lines:
        r=json.loads(line)
        require(type(r)==dict and set(r)=={"id","text"} and type(r["text"])==str,"supply id and raw text")
        k=r["id"]
        require(type(k)==str and k in q and k not in pred,"unexpected or repeated ID")
        pred[k]=parse(r["text"])
    require(set(pred)==set(q),"missing IDs")
    return pred


def display(result):
    for g in "AB":
        z=result["groups"][g]
        print("Cohort",g)
        for a,d in z["arms"].items():
            t=d["total"]
            print(a,"correct",t["correct"],"/",t["n"],"invalid",t["invalid"],
                  "presence gap %.2f pp"%(200*t["target"]/t["n"]),"gate",d["gate"])
        for a,e in z["effects"].items():
            print(a,"minus off %.2f pp"%(100*e["count"]/e["n"]),"owner sign tail",e["tail"])
    print("Passed in both cohorts",result["passes_both"])


def inspect(key,model):
    p=read("panel.json")
    choices=[(s,b) for s in p["selected"] for b in s["blocks"] if b["id"]==key]
    require(len(choices)==1,"use a block ID from CASES.md")
    s,b=choices[0]
    r=p["roster"][s["unit"]]
    data=read("raw/"+model+".json")["answers"]
    print(r["repo"],r["file"],r["line"],"cohort",s["cohort"])
    for i in range(2):
        y=b["answers"][i]
        print("\nInput",b["inputs"][i],"return",y)
        print("Unused pair | Off | Full | Generated | P(correct digit at first step) off -> full")
        for side,mask,o in variants(b):
            if i!=side:
                continue
            row=data[codeid(b,i,mask,o)]
            probs=[math.exp(row[a][2][y]-row[a][3]) for a in ("off","full")]
            print(slots(b,mask,o) if mask!="base" else "none",
                  *(json.dumps(row[a][0])for a in ARMS),"%.5f -> %.5f"%tuple(probs),sep=" | ")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    ops=parser.add_subparsers(dest="op",required=True)
    to_file=ops.add_parser("export")
    to_file.add_argument("source",type=Path)
    to_file.add_argument("dest",type=Path)
    grade=ops.add_parser("grade")
    for arm in ARMS:
        grade.add_argument("--"+arm,type=Path,required=True)
    grade.add_argument("--json",action="store_true")
    show=ops.add_parser("inspect")
    show.add_argument("block")
    show.add_argument("--model",choices=MODELS,default="Q7")
    args=parser.parse_args()
    check("protocol")
    if args.op=="export":
        export(args.source,args.dest)
    elif args.op=="inspect":
        check("forecasts")
        inspect(args.block,args.model)
    else:
        q=read("questions.json")
        result=analysis({a:load(getattr(args,a).read_bytes().splitlines(),q) for a in ARMS},q,read("panel.json"))
        if args.json:
            print(json.dumps(result))
        else:
            display(result)
