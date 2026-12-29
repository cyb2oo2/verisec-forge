"""Paired teacher-forced likelihood audit. No outcome files or later source."""
from infer import *

LETTERS="OMB?"

def compare(m,d,out):
    check("protocol")
    check("forecasts")
    path=ROOT/out/(m+".json")
    require(m in MODELS and not path.exists(),"model or overwrite")
    p=packet(d)
    original=read("raw/"+m+".json")
    start=perf_counter()
    import torch
    from transformers import AutoTokenizer,AutoModelForCausalLM,BitsAndBytesConfig
    from tokenizers import Tokenizer
    src=location(m)
    codec=AutoTokenizer.from_pretrained(src,local_files_only=True)
    tok=Tokenizer.from_file(str(src/"tokenizer.json"))
    ids=lambda s:tok.encode(s,add_special_tokens=False).ids
    symbols={s:ids(s)[0] for s in SYMBOLS}
    require(all(ids(k)==[v] for k,v in symbols.items()),"alphabet")
    split=[[symbols["/"],symbols[c]] for c in LETTERS]
    canonical=[ids("/"+c) for c in LETTERS]
    require(canonical==split or all(len(z)==1 for z in canonical),"encoding")
    options={k:[z[-1] for z in v] for k,v in (("split",split),("canonical",canonical))}
    rows={}
    keys={}
    for k in sorted(p):
        for arm in ARMS:
            xs=[]
            for j,row in enumerate(original["search"][k][arm]):
                user=search(p[k],arm,xs)
                chat=codec.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=user)],tokenize=False,add_generation_prompt=True)
                seq=ids(chat)
                require(sha(user)==row["prompt"] and sha(seq)==row["ids"],"prompt changed")
                x,y,c=validate_wire(row["wire"])
                xs.append(x)
                s=dec(x)+"/"+dec(y)
                start_ids=[symbols[v] for v in s]
                require(start_ids==ids(s),"digits")
                for t,choice in zip(LETTERS,canonical):
                    require(start_ids+choice==ids(s+"/"+t) and
                            tok.decode(start_ids+choice,skip_special_tokens=False)==s+"/"+t,"surface")
                key=(k,arm,j)
                rows[key]=seq+start_ids+[symbols["/"]]
                keys[key]=c
    torch.manual_seed(350147)
    net=AutoModelForCausalLM.from_pretrained(src,dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    pad=codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    log=dict(model=m,forecasts=check("forecasts"),reader=sha(Path(__file__).read_bytes()),
             letters=LETTERS,split=split,canonical=canonical,load=perf_counter()-start,
             rows={k:{a:[None]*ROUNDS for a in ARMS} for k in p},batches=[])
    with torch.inference_mode():
        for i,group in enumerate(batches(rows)):
            w=max(len(rows[z]) for z in group)
            inputs=torch.tensor([[pad]*(w-len(rows[z]))+rows[z] for z in group],device="cuda")
            att=torch.tensor([[0]*(w-len(rows[z]))+[1]*len(rows[z]) for z in group],device="cuda")
            logits=net(input_ids=inputs,attention_mask=att,position_ids=(att.cumsum(-1)-1).clamp_min(0),
                       use_cache=False,logits_to_keep=2).logits
            log["batches"].append([len(group),w])
            values={t:logits[:,-(2 if t=="canonical" and split!=canonical else 1),s].float().tolist()
                    for t,s in options.items()}
            for h,(k,a,j) in enumerate(group):
                log["rows"][k][a][j]={t:z[h] for t,z in values.items()}
            if i%45==0:print(m,i,round(perf_counter()-start,2),flush=True)
    log.update(wall=perf_counter()-start,peak=torch.cuda.max_memory_allocated())
    save(path,log,True)
    print(m,len(keys),round(log["wall"],2),flush=True)

if __name__=="__main__":
    compare(sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3]) if len(sys.argv)>3 else Path("paired"))
