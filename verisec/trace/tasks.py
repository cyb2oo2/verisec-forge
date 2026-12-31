"""Compile blinded fixed prompts, checked labels and calibration controls."""
from design import *

LANES = ("verdict","value","first","second","last","given")
SYSTEM = "Follow the question and keep your answer brief."
WORD = "Reply with only Yes or No."
NUMBER = "Give only the integer."
CANDIDATES = ("No.", "Yes.")
DEPTHS = (0.25,0.5,0.75,1.0)


def controls():
    out=[]
    for kind,n in (("copy",12),("arithmetic",24)):
        for j in range(n):
            yes=j%2==0
            val=(j*7+3)%10
            alt=(val+1+j%8)%10
            if kind=="copy":
                word=f"The stated answer for item {j+1} is {'Yes' if yes else 'No'}. Repeat that answer."
                number=f"The recorded integer for item {j+1} is {val}. Repeat that integer."
            else:
                x=1+j%5
                y=1+(j//5)%5
                val=x+y
                alt=val+1
                word=f"Is {x} + {y} equal to {val if yes else alt}?"
                number=f"What is {x} + {y}?"
            out.append((kind,j,word+" "+WORD,number+" "+NUMBER,int(yes),val))
    return out


def add(control,tag,text,truth,entries,packet,**info):
    k=sha(["task",control,tag,info])[:16]
    require(k not in entries,"duplicate id")
    entries[k]=dict(group=control,task=tag,answer=truth,**info)
    packet[k]=text
    return k


def build(views=None):
    frame=read("frame.json")
    traces=read("traces.json")
    if views is not None:
        require(sha(views)==frame["views"],"view")
    entries,packet,cases={},{},{}
    for g,j,w,n,a,v in controls():
        add(g,"verdict",w,a,entries,packet,j=j)
        add(g,"value",n,v,entries,packet,j=j)
    for p in frame["pairs"]:
        for b in p["blocks"]:
            for k in p["units"]:
                code=views[k] if views else "{function}"
                for i in b["calls"]:
                    x=list(DOMAIN[i])
                    evidence=traces[k]["calls"][str(i)]
                    target=evidence["result"]
                    seq=evidence["states"]
                    watch=traces[k]["watch"]
                    claim=b["claim"]
                    cid=sha(["case",k,i])[:15]
                    yes=int(target==claim)
                    stem=f"Python function\n{code}\n\nCall: evaluate({x})\n"
                    question=f"Does this call return {claim}? {WORD}"
                    labels=dict(verdict=yes,value=target,first=seq[0],second=seq[1],last=seq[-1],given=yes)
                    prompts=dict(verdict=stem+question,value=stem+"What integer does this call return? "+NUMBER,
                                 given=stem+f"A trusted Python interpreter ran this call and returned {target}.\n"+question)
                    for tag in ("first","second","last"):
                        prompts[tag]=(stem+f"Immediately after the {tag} completed iteration of the outermost loop, "
                                      f"what is the value of {watch}? "+NUMBER)
                    keys={}
                    for tag in LANES if p["split"]=="test" else LANES[:2]:
                        keys[tag]=add(p["split"],tag,prompts[tag],labels[tag],entries,packet,case=cid)
                    cases[cid]=dict(split=p["split"],pair=p["id"],block=b["id"],unit=k,family=frame["roster"][k]["family"],
                                    index=i,claim=claim,answer=yes,result=target,states=seq,watch=watch,ids=keys)
    order=sorted(cases)
    return dict(cases=cases,entries=entries,order=order),packet


def emit(d):
    catalog,texts=build(read(d/"views.json"))
    require(len(texts)==len(set(texts.values())),"repeated text")
    # Inference needs opaque prompt IDs, channel type and whether to retain the pre-answer representation.
    packed={k:dict(user=v,word=catalog["entries"][k]["task"] in ("verdict","given"),
                   keep=catalog["entries"][k]["task"] in ("verdict","value") and
                   catalog["entries"][k]["group"] in ("train","test")) for k,v in texts.items()}
    feature_order={name:[catalog["cases"][k]["ids"][name] for k in catalog["order"]] for name in ("verdict","value")}
    packet=dict(prompts=packed,order=feature_order)
    catalog["hashes"]={k:sha(v) for k,v in texts.items()}
    catalog["packet"]=sha(packet)
    return catalog,packet


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    catalog,packet=emit(d)
    if "--check" in sys.argv:
        require(catalog==read("catalog.json"),"catalog")
    else:
        save("catalog.json",catalog,True)
        save("packet.lock.json",dict(packet=sha(packet)))
        save(d/"packet.json",packet,True)
    print(len(catalog["entries"]),"questions;",len(catalog["cases"]),"crossed cases")
