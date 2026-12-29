"""Batched local inference. Reads one blinded packet, without an execution engine."""
import os
import sys
import importlib.metadata
from time import perf_counter
from policy import *

def location(m):
    name,rev=read("../models.json")[m]
    local=Path("models")/name.split("/")[-1]/rev
    cache=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+m,local if local.is_dir() else cache))

def packet(d):
    p=json.loads((d/"packet.json").read_bytes())
    require(sha(p)==read("screen.json")["packet"] and len(p)==29,"packet")
    require(all(set(v)=={"source","returns"} for v in p.values()),"unexpected field")
    return p

def earlier(log,arm,k):
    return [validate_wire(row["wire"])[0] for row in log["search"][k][arm]]

def prompts(p,log,arm):
    if arm=="free":return {k:one(v) for k,v in p.items()}
    if arm=="rule":return {k:rule(v) for k,v in p.items()}
    if arm=="revise":
        text={k:t["text"] for k,t in log["rule"].items()}
        return {k:rule(v,text[k]) for k,v in p.items() if not gate(text[k])["admit"]}
    raise ValueError(arm)

def batches(enc):
    group=[]
    for k in sorted(enc,key=lambda k:(len(enc[k]),sha(k))):
        if group and (len(group)==6 or len(enc[k])*(len(group)+1)>2100):
            yield group
            group=[]
        group.append(k)
    if group:yield group

class Grammar:
    def __init__(self,w,symbol_ids,forced):
        self.w=w
        self.lookup={v:k for k,v in symbol_ids.items()}
        self.symbol_ids=symbol_ids
        self.forced=forced
    def __call__(self,input_ids,scores):
        import torch
        seq=input_ids[:,self.w:].tolist()
        indices=[]
        for toks,force in zip(seq,self.forced,strict=True):
            s="".join(self.lookup[i] for i in toks)
            choices=mask(s,force)
            indices.append([self.symbol_ids[c] for c in choices.ljust(4,choices[-1])])
        ii=torch.tensor(indices,device=scores.device)
        vals=torch.gather(scores,1,ii)
        return torch.full_like(scores,-float("inf")).scatter_(1,ii,vals)

def run(m,d,out):
    path=ROOT/out/(m+".json")
    require(m in MODELS and not path.exists(),"model or overwrite")
    digest=check("protocol")
    p=packet(d)
    start=perf_counter()
    import torch
    from transformers import AutoTokenizer,AutoModelForCausalLM,BitsAndBytesConfig,LogitsProcessorList
    from tokenizers import Tokenizer
    src=location(m)
    codec=AutoTokenizer.from_pretrained(src,local_files_only=True)
    tok=Tokenizer.from_file(str(src/"tokenizer.json"))
    symbols={s:tok.encode(s,add_special_tokens=False).ids for s in SYMBOLS}
    require(all(len(x)==1 for x in symbols.values()),"alphabet")
    symbols={s:x[0] for s,x in symbols.items()}
    torch.manual_seed(350147)
    net=AutoModelForCausalLM.from_pretrained(src,dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    pad=codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    eos=net.generation_config.eos_token_id
    stop=eos if isinstance(eos,list) else [eos]
    log=dict(model=m,protocol=digest,python=sys.version.split()[0],device=torch.cuda.get_device_name(),
        cuda=torch.version.cuda,load=perf_counter()-start,versions={v:importlib.metadata.version(v)
        for v in ("torch","transformers","tokenizers","accelerate","bitsandbytes")},
        search={k:{a:[] for a in ARMS} for k in p},batches=[])

    def tokens(text):
        s=codec.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=text)],tokenize=False,add_generation_prompt=True)
        v=tok.encode(s,add_special_tokens=False).ids
        require(len(v)<=1400 and tok.decode(v,skip_special_tokens=False)==s,"template")
        return v

    def generate(texts,seqs,arm,w,limit,forces=None):
        t0=perf_counter()
        ids=torch.tensor([[pad]*(w-len(seq))+seq for seq in seqs],device="cuda")
        att=torch.tensor([[0]*(w-len(seq))+[1]*len(seq) for seq in seqs],device="cuda")
        b=len(log["batches"])
        kwargs={}
        if forces is not None:kwargs["logits_processor"]=LogitsProcessorList([Grammar(w,symbols,forces)])
        with torch.inference_mode():
            y=net.generate(input_ids=ids,attention_mask=att,max_new_tokens=limit,do_sample=False,num_beams=1,
                           use_cache=True,pad_token_id=pad,temperature=None,top_p=None,top_k=None,**kwargs)
        rows=[]
        for j,out_ids in enumerate(y[:,w:].tolist()):
            n=next((i+1 for i,c in enumerate(out_ids) if c in stop),len(out_ids))
            val=tok.decode(out_ids[:n],skip_special_tokens=True)
            item=dict(prompt=sha(texts[j]),ids=sha(seqs[j]),n=len(seqs[j]),generated=n,batch=b)
            if forces is None:item.update(text=val)
            else:
                x,_,_=validate_wire(val,forces[j])
                item.update(wire=val,forced=len(x)+1 if forces[j] else 0)
            rows.append(item)
        torch.cuda.synchronize()
        log["batches"].append(dict(group=arm,seconds=perf_counter()-t0,rows=len(seqs),width=w,out=y.shape[1]-w))
        del ids,att,y
        if torch.cuda.memory_reserved()>7.4*2**30:torch.cuda.empty_cache()
        return rows

    for arm in ("free","rule","revise"):
        tasks=prompts(p,log,arm)
        enc={k:tokens(s) for k,s in tasks.items()}
        print(m,arm,len(enc),round(perf_counter()-start,1),flush=True)
        rec=log[arm]={}
        for keys in batches(enc):
            rows=generate([tasks[k] for k in keys],[enc[k] for k in keys],arm,max(len(enc[k]) for k in keys),64 if arm=="free" else 112)
            rec.update(zip(keys,rows,strict=True))

    baselines={k:fixed(k,x) for k,x in p.items()}
    for t in range(ROUNDS):
        for j,k in enumerate(sorted(p,key=sha)):
            aseq=sorted(ARMS,key=lambda a:sha(["slots",k,t,a]))
            texts=[search(p[k],a,earlier(log,a,k)) for a in aseq]
            ids=[tokens(s) for s in texts]
            w=max(map(len,ids))
            lanes=6 if w*6<=2300 else (3 if w*3<=2300 else 2)
            forces=[baselines[k][a][t] if a in OUTSIDE else None for a in aseq]
            for offset in range(0,6,lanes):
                sub=slice(offset,offset+lanes)
                rows=generate(texts[sub],ids[sub],"matched",w,WIDTH,forces[sub])
                for a,row in zip(aseq[sub],rows,strict=True):log["search"][k][a].append(row)
            if (j+1)%10==0 or j+1==len(p):print(m,t+1,j+1,round(perf_counter()-start,1),flush=True)
    log.update(wall=perf_counter()-start,peak=torch.cuda.max_memory_allocated())
    save(path,log,compact=True)
    print(m,"saved",round(log["wall"],1),round(log["peak"]/2**30,2),flush=True)

if __name__=="__main__":
    run(sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3]) if len(sys.argv)>3 else Path("raw"))
