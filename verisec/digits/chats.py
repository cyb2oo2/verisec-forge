"""Re-use the prior chat interface. Verify exact full-prompt token contrasts."""
from packet import *
sys.path.remove(str(RESUME))
sys.path.insert(1,str(RESUME))
import infer as interface

require(Path(interface.__file__).parent==RESUME and interface.SYSTEM==SYSTEM,"chat template")


def audit(model,prepared,digits,panel):
    patches=0
    pairs=0
    for s in panel["selected"]:
        for b in s["blocks"]:
            def tok(i,mask,order):
                return prepared[codeid(b,i,mask,order)]
            z=[digits[y]for y in b["answers"]+b["fillers"]]
            for i,mask,order in variants(b):
                ids=tok(i,mask,order)
                if i==0:
                    require(Counter(ids)==Counter(tok(1,mask,order)),"permutation bag")
                    pairs+=1
                if mask=="base":
                    require(not set(ids)&set(z),"base visibility")
                    continue
                expected=slots(b,mask,order)
                require(Counter(t for t in ids if t in z)==Counter(digits[y] for y in expected),"digit exposure")
                require(Counter(ids)==Counter(tok(i,mask,1-order)),"slot permutation")
                for j in range(2):
                    if mask[j]!="0":
                        continue
                    other=tok(i,mask[:j]+"1"+mask[j+1:],order)
                    diff=[(a,c)for a,c in zip(ids,other,strict=True) if a!=c]
                    require(diff==[(z[2+j],z[j])],"one changed token")
                    patches+=1
    print(model,len(prepared),"chats",patches,"single-token edits",pairs,"same-bag input changes",flush=True)


def load(m,d):
    packet=read(d/"packet.json")
    require(sha(packet)==read("packet.lock.json")["packet"],"packet digest")
    tokenizer,vocab,ids,digits=interface.tokenize(m,packet)
    signatures={k:[len(t),sha(t),[j for j,n in enumerate(digits) if n in t]] for k,t in ids.items()}
    return tokenizer,vocab,ids,dict(model=m,digits=digits,signatures=signatures)


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    for m in MODELS:
        _,_,ids,z=load(m,d)
        audit(m,ids,z["digits"],read("panel.json"))
        if "--save" in sys.argv:
            save("tokens/"+m+".json",z)
        else:
            require(z==read("tokens/"+m+".json"),"token drift")
