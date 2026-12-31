"""Portable free-answer adapter. Never calls a model or executes upstream code."""
import argparse
from base import *
from make import SYSTEM
from score import grade,parse
import json


def export(d,path):
    packet=read(d.resolve()/"packet.json")
    require(sha(packet)==read("packet.lock.json")["packet"],"packet")
    with path.open("xb") as f:
        for k in sorted(packet):
            f.write(encode(dict(id=k,system=SYSTEM,user=packet[k]))+b"\n")
    print(len(packet),"independent prompts")


def load(lines,q):
    pred={}
    for line in lines:
        r=json.loads(line)
        require(type(r)==dict and set(r)=={"id","text"} and type(r["text"])==str,"expected id and text")
        k=r["id"]
        require(type(k)==str and k in q and k not in pred,"invalid or repeated id")
        pred[k]=parse(r["text"])
    require(set(pred)==set(q),"missing id")
    return pred


def summary(z):
    print("Calibration",z["checks"],"Gate",z["gate"],"Both cohorts passed",z["replicated"])
    for name,v in z["groups"].items():
        print(f"\n{name}   Difference in differences {v['contrast']}/{v['arms']['live']['active']['n']}   "
              f"Owner sign tail {v['tail']:.5f}")
        print("Condition | N | Active switches | Quiet switches | Exact active | Exact quiet | All four | Invalid calls")
        for k,w in v["arms"].items():
            a,b=w["active"],w["quiet"]
            print(k,a["n"],a["switch"],b["switch"],a["exact"],b["exact"],w["all4"],a["invalid"]+b["invalid"],sep=" | ")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="op",required=True)
    write=sub.add_parser("export")
    write.add_argument("directory",type=Path)
    write.add_argument("dest",type=Path)
    reader=sub.add_parser("grade")
    reader.add_argument("answers",type=Path)
    reader.add_argument("--json",action="store_true")
    args=parser.parse_args()
    check("protocol")
    if args.op=="export":
        export(args.directory,args.dest)
    else:
        q=read("questions.json")
        fitted=grade(load(args.answers.read_bytes().splitlines(),q),read("panel.json"),q)
        if args.json:
            print(json.dumps(fitted))
        else:
            summary(fitted)
