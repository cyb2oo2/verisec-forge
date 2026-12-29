"""Numerical replication of the frozen primary contrast, without batches or padding.
This is not used to select a reader, change a prediction or define a new endpoint.
"""
import time
from common import *
from measure import location
from tasks import SYSTEM

LABELS="YN?"


def run(model,d,folder):
    path=ROOT/folder/(model+".json")
    require(not path.exists() and model in MODELS,"output path")
    start=time.perf_counter()
    check("protocol")
    check("forecasts")
    prompts=read(d.resolve()/"prompts.json")
    require(sha(prompts)==read("packet.lock.json")["prompts"],"prompt drift")
    import torch
    from transformers import AutoModelForCausalLM,AutoTokenizer,BitsAndBytesConfig
    from tokenizers import Tokenizer
    src=location(model)
    chat=AutoTokenizer.from_pretrained(src,local_files_only=True)
    tok=Tokenizer.from_file(str(src/"tokenizer.json"))
    ids=lambda s:tok.encode(s,add_special_tokens=False).ids
    torch.manual_seed(501183)
    net=AutoModelForCausalLM.from_pretrained(src,dtype=torch.bfloat16,attn_implementation="sdpa",
         device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
         load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
         ).eval().requires_grad_(False)
    artifact=dict(model=model,script=sha(Path(__file__).read_bytes()),records={})
    with torch.inference_mode():
        def next_values(prefix,candidates):
            v=net(input_ids=torch.tensor([prefix],device="cuda"),use_cache=False,logits_to_keep=1).logits[0,-1]
            return v.float().log_softmax(-1)[candidates].tolist()
        for n,(k,items) in enumerate(prompts.items()):
            chat_text=chat.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=items[0])],
                                               tokenize=False,add_generation_prompt=True)
            base=ids(chat_text+"37")
            # Tokenize the whole transcript with the answer attached. Only the next-token
            # prefix needed at that point is passed to the model in each call.
            full=[ids(chat_text+"37/"+letter) for letter in LABELS]
            tail=[z[len(base):] for z in full]
            slash=ids("/")
            letters=[ids(a)[0] for a in LABELS]
            require(all(base+suffix==seq for suffix,seq in zip(tail,full)) and len(slash)==1,"boundary")
            for i,letter in enumerate(LABELS):
                require(tok.decode(base+slash+[letters[i]],skip_special_tokens=False)==chat_text+"37/"+letter,"surface")
            split=next_values(base+slash,letters)
            left=next_values(base,[slash[0]]+[z[0] for z in tail])
            if model=="DS":
                require(tail==[slash+[v] for v in letters],"identity")
                # Re-evaluate using a separate model call on canonical tokens.
                right=next_values(full[0][:-1],[z[-1] for z in full])
                native=[left[0]+s for s in right]
            else:
                require(all(len(z)==1 for z in tail),"joined")
                native=left[1:]
            artifact["records"][k]=dict(split=[left[0]+s for s in split],native=native)
            if n%100==0:print(model,n,round(time.perf_counter()-start,1),flush=True)
    artifact["seconds"]=time.perf_counter()-start
    save(path,artifact,True)
    print(model,len(prompts),round(artifact["seconds"],1),flush=True)


def audit(model):
    data=read("single/"+model+".json")
    require(data["script"]==sha(Path(__file__).read_bytes()) and data["model"]==model,"implementation")
    logs=read("raw/"+model+".json")
    require(set(data["records"])==set(logs["rows"]),"keys")
    from tasks import questions
    from collections import Counter
    counts=Counter()
    by_task={}
    for q in questions()[0]:
        k=q["id"]
        c=by_task.setdefault(q["task"],Counter())
        left=logs["rows"][k][0]["slash"]
        flips=[]
        for source in ([ [left[0]+z for z in left[1]],left[-1] if len(left)==3 else [left[0]+z for z in left[1]] ],
                       [data["records"][k]["split"],data["records"][k]["native"]]):
            choices=[]
            for i,scores in enumerate(source):
                a=logs["alphabet"]
                ids=[a["codes"][v] if i==0 else a["joined"]["slash"][v][-1] for v in LABELS]
                choices.append(max(range(3),key=lambda j:(scores[j],-ids[j])))
            flips.append(choices)
        if model=="DS":
            require(data["records"][k]["split"]==data["records"][k]["native"],"repeated identity")
        for ctr in (c,counts):
            ctr["n"]+=1
            ctr["primary_flips"]+=flips[0][0]!=flips[0][1]
            ctr["single_flips"]+=flips[1][0]!=flips[1][1]
            ctr["split_drift"]+=flips[0][0]!=flips[1][0]
            ctr["native_drift"]+=flips[0][1]!=flips[1][1]
            ctr["joint_drift"]+=flips[0]!=flips[1]
    return dict(total=dict(counts),panels={k:dict(v) for k,v in by_task.items()},seconds=round(data["seconds"],3))


if __name__=="__main__":
    if sys.argv[1]=="--check":
        result={m:audit(m) for m in MODELS}
        for m,d in result.items():print(m,d["total"],d["seconds"])
        if "--save" in sys.argv:save("numerics.json",result)
        else:require(result==read("numerics.json"),"numerical audit")
    else:
        run(sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3]) if len(sys.argv)>3 else Path("single"))
