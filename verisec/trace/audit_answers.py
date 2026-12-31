"""Portable, model-independent audit for free responses. No inference provider required."""
import argparse
from common import read, sha, check, require, encode, Path, json
from tasks import SYSTEM
from score import calibration, exact, paired, parse, transition


def keys(q, oracle=False):
    return sorted(k for k, row in q["entries"].items()
                  if row["group"]!="train" and (row["task"]=="given")==oracle)


def export(q, directory, dest, oracle):
    bundle=read(directory.resolve()/"packet.json")
    require(sha(bundle)==q["packet"],"use a reconstructed prompt packet")
    with dest.open("xb") as fp:
        for k in keys(q,oracle):
            user=bundle["prompts"][k]["user"]
            require(sha(user)==q["hashes"][k],"prompt digest")
            fp.write(encode(dict(id=k,system=SYSTEM,user=user))+b"\n")


def load(path,wanted):
    answers={}
    for line in path.read_bytes().splitlines():
        row=json.loads(line)
        require(type(row) is dict and set(row)=={"id","text"} and type(row["text"]) is str,"expected id and text")
        key=row["id"]
        require(type(key) is str and key not in answers,"non-string or duplicate id")
        answers[key]=row["text"]
    require(set(answers)==set(wanted),"missing or unexpected IDs")
    return answers


def audit(q,answers):
    require(set(answers)==set(keys(q)),"552 primary responses required")
    cases=[q["cases"][k] for k in q["order"] if q["cases"][k]["split"]=="test"]
    def channel(name):
        return [parse(answers[r["ids"][name]],name=="verdict") for r in cases]
    log=dict(free={k:[v] for k,v in answers.items()},
             scores={k:True for k in answers if q["entries"][k]["task"]=="verdict"})
    gates={a:calibration(log,q["entries"],"free",t) for a,t in [("word","verdict"),("number","value")]}
    words=channel("verdict")
    values=channel("value")
    equality=[int(n==r["claim"]) if n is not None else None for n,r in zip(values,cases)]
    both=[(v,n) for v,n in zip(words,equality) if v is not None and n is not None]
    targets=[r["result"] for r in cases]
    matches=[r["answer"] for r in cases]
    states={a:exact(channel(a),[r["states"][i] for r in cases]) for a,i in [("first",0),("second",1),("last",-1)]}
    return dict(calibration=gates,verdict=paired(cases,words),numeric_gate=paired(cases,equality),
                returns=exact(values,targets),states=states,valid_pairs=len(both),
                contradictions=sum(v!=n for v,n in both),transitions=transition(words,equality,matches),
                jointly_correct=sum(w==a and n==t for w,a,n,t in zip(words,matches,values,targets)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    subs=parser.add_subparsers(dest="op",required=True)
    exp=subs.add_parser("export",help="Write only task IDs, system and user messages to new JSONL")
    exp.add_argument("directory",type=Path,help="output from restore.py")
    exp.add_argument("dest",type=Path)
    exp.add_argument("--oracle",action="store_true",help="Only the 96 prompts revealing interpreter results")
    grade=subs.add_parser("score",help="Score 552 free responses from JSONL")
    grade.add_argument("answers",type=Path)
    grade.add_argument("--oracle",type=Path,help="optional 96 separate control responses")
    args=parser.parse_args()
    check("protocol")
    q=read("catalog.json")
    if args.op=="export":
        export(q,args.directory,args.dest,args.oracle)
        print(len(keys(q,args.oracle)),"independent chats exported")
    else:
        result=audit(q,load(args.answers,keys(q)))
        if args.oracle:
            extra=load(args.oracle,keys(q,True))
            cases=[q["cases"][k] for k in q["order"] if q["cases"][k]["split"]=="test"]
            result["given_return_control"]=paired(cases,[parse(extra[r["ids"]["given"]],True) for r in cases])
        print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
