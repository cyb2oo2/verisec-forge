"""One local checkpoint per process. Generation and blind probes precede all supplied calls."""
import importlib.metadata
import os
import sys
from time import perf_counter
from tasks import *

def location(m):
    name,rev=read("../models.json")[m]
    local=Path("models")/name.split("/")[-1]/rev
    cache=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+m,local if local.is_dir() else cache))

def jobs(phase,arm,views,previous):
    if phase=="blind":return blind(views,arm,previous)
    if phase=="canary":return judge(synthetic(),arm)
    check("forecasts")
    return judge(observations(views,read("cases.json"),read("answers.json")),arm)

def batches(enc):
    group=[]
    for k in sorted(enc,key=lambda k:(len(enc[k]),sha(k))):
        if group and (len(group)==6 or len(enc[k])*(len(group)+1)>2100):
            yield group
            group=[]
        group.append(k)
    if group:yield group

def run(m,phase,d,out):
    path=ROOT/out/phase/(m+".json")
    require(m in MODELS and not path.exists(),"model or overwrite")
    digest=check("policy")
    if phase=="judge":check("forecasts")
    views=json.loads((d/"blind.json").read_bytes())
    require(sha(views)==read("panel.digest.json")["views"],"blind digest")
    start=perf_counter()
    import torch
    from transformers import AutoTokenizer,AutoModelForCausalLM,BitsAndBytesConfig
    from tokenizers import Tokenizer
    src=location(m)
    codec=AutoTokenizer.from_pretrained(src,local_files_only=True)
    tok=Tokenizer.from_file(str(src/"tokenizer.json"))
    letters=[tok.encode(s,add_special_tokens=False).ids for s in LETTERS]
    require(all(len(x)==1 for x in letters),"letters")
    torch.manual_seed(350147)
    net=AutoModelForCausalLM.from_pretrained(src,dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    pad=codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    eos=net.generation_config.eos_token_id
    stop=eos if isinstance(eos,list) else [eos]
    log=dict(model=m,phase=phase,lock=digest,python=sys.version.split()[0],device=torch.cuda.get_device_name(),
        cuda=torch.version.cuda,load=perf_counter()-start,versions={p:importlib.metadata.version(p)
        for p in ("torch","transformers","tokenizers","accelerate","bitsandbytes")},records={},batches=[])
    arms={"blind":BLIND,"canary":READOUT,"judge":("value","nocode",*READOUT)}[phase]
    for arm in arms:
        tasks=jobs(phase,arm,views,log["records"])
        rec=log["records"][arm]={}
        enc={}
        for k,text in tasks.items():
            s=codec.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=text)],tokenize=False,add_generation_prompt=True)
            v=tok.encode(s,add_special_tokens=False).ids
            require(len(v)<=1750 and tok.decode(v,skip_special_tokens=False)==s,"template or length")
            enc[k]=v
        print(m,phase,arm,len(enc),sum(map(len,enc.values())),round(perf_counter()-start,1),flush=True)
        for keys in batches(enc):
            w=max(len(enc[k]) for k in keys)
            t0=perf_counter()
            ids=torch.tensor([[pad]*(w-len(enc[k]))+enc[k] for k in keys],device="cuda")
            mask=torch.tensor([[0]*(w-len(enc[k]))+[1]*len(enc[k]) for k in keys],device="cuda")
            bid=len(log["batches"])
            with torch.inference_mode():
                if arm=="letters":
                    logits=net(input_ids=ids,attention_mask=mask,position_ids=(mask.cumsum(1)-1).clamp(min=0),
                        use_cache=False,logits_to_keep=1).logits[:,-1,[v[0] for v in letters]].float()
                    require(torch.isfinite(logits).all().item(),"nonfinite")
                    outdata=[dict(scores=x,tokens_out=0) for x in logits.cpu().tolist()]
                    width=0
                    del logits
                else:
                    y=net.generate(input_ids=ids,attention_mask=mask,max_new_tokens=BUDGET[arm],
                          do_sample=False,num_beams=1,use_cache=True,pad_token_id=pad,temperature=None,top_p=None,top_k=None)
                    outdata=[]
                    width=y.shape[1]-w
                    for tokens in y[:,w:].tolist():
                        n=next((j+1 for j,x in enumerate(tokens) if x in stop),len(tokens))
                        outdata.append(dict(text=tok.decode(tokens[:n],skip_special_tokens=True),tokens_out=n,ended=tokens[n-1] in stop))
                    del y
            torch.cuda.synchronize()
            log["batches"].append(dict(arm=arm,seconds=perf_counter()-t0,padded_in=w*len(keys),padded_out=width*len(keys)))
            for k,result in zip(keys,outdata,strict=True):
                rec[k]=dict(prompt=sha(tasks[k]),tokens_in=len(enc[k]),ids=sha(enc[k]),batch=bid,**result)
            del ids,mask
            if torch.cuda.memory_reserved()>7.3*2**30:torch.cuda.empty_cache()
    log.update(wall=perf_counter()-start,peak=torch.cuda.max_memory_allocated())
    save(path,log)
    print(m,phase,"saved",round(log["wall"],1),round(log["peak"]/2**30,2),flush=True)

if __name__=="__main__":
    run(sys.argv[1],sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]) if len(sys.argv)>4 else Path("raw"))
