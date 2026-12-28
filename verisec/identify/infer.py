"""Blind single-letter likelihood runs. Log every placement, without computing any endpoint."""
import argparse
import importlib.metadata
import os
from pathlib import Path
from time import perf_counter
import sys
from common import ROOT,read,sha,save,require,check
from tasks import rank_tasks,reader_tasks,placements,input_text,SYSTEM


def location(model):
    name,rev=read("../models.json")[model]
    local=Path("models")/name.split("/")[-1]/rev
    default=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+model,local if local.is_dir() else default))

def prep(codec,native,task):
    question,opts=task
    ids=[]
    for order in placements(opts):
        prompt=input_text(question,order)
        chat=codec.apply_chat_template([dict(role="system",content=SYSTEM),
            dict(role="user",content=prompt)],tokenize=False,add_generation_prompt=True)
        seq=native.encode(chat,add_special_tokens=False).ids
        require(len(seq)<=1700 and native.decode(seq,skip_special_tokens=False)==chat,"token loss or overflow")
        ids.append(seq)
    return ids

def run(model,stage,cache,path,preflight):
    from tokenizers import Tokenizer
    from transformers import AutoTokenizer
    source=location(model)
    codec=AutoTokenizer.from_pretrained(source,local_files_only=True)
    native=Tokenizer.from_file(str(source/"tokenizer.json"))
    data=rank_tasks(cache) if stage=="rank" else reader_tasks(cache,model)
    require(sha(data)==read('render.json')['rank'] if stage=='rank' else sha(data)==read('reader.json')[model],'render drift')
    encoded={k:prep(codec,native,v) for k,v in data.items()}
    letters=[native.encode(s,add_special_tokens=False).ids for s in "ABCD"]
    require(all(len(a)==1 for a in letters),"letters")
    print(model,len(data),sum(map(len,encoded.values())),max(len(x) for q in encoded.values() for x in q),
          sum(len(x) for q in encoded.values() for x in q),flush=True)
    if preflight:
        return
    lock=check("protocol.lock.json" if stage=="rank" else "reader.lock.json")
    require(not path.exists(),"completed run exists")
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    torch.manual_seed(815173)
    start=perf_counter()
    net=AutoModelForCausalLM.from_pretrained(source,dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
            load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    log=dict(model=model,protocol=lock,python=sys.version.split()[0],device=torch.cuda.get_device_name(),
        cuda=torch.version.cuda,load=perf_counter()-start,versions={p:importlib.metadata.version(p)
         for p in ("torch","transformers","tokenizers","accelerate","bitsandbytes")},batches=[],records={})
    pad=codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    buckets={}
    for k,seqs in encoded.items():
        view=k.split('/')[1]+'-'+str(len(seqs))
        buckets.setdefault(view,[]).append(k)
    for view,keys in buckets.items():
        # Keep all placements together. No label or outcomes enter scheduling.
        keys.sort(key=lambda k:(max(map(len,encoded[k])),sha(k)))
        batches=[]
        buffer=[]
        for name in keys:
            seqs=encoded[name]
            if buffer and ((len(buffer)+1)*len(seqs)*max(map(len,seqs))>4800 or len(buffer)*len(seqs)>=18):
                batches.append(buffer)
                buffer=[]
            buffer.append(name)
        if buffer:
            batches.append(buffer)
        for i,group in enumerate(batches):
            seqs=[s for k in group for s in encoded[k]]
            n=len(encoded[group[0]])
            width=max(map(len,seqs))
            start=perf_counter()
            ids=torch.tensor([[pad]*(width-len(x))+x for x in seqs],device="cuda")
            mask=torch.tensor([[0]*(width-len(x))+[1]*len(x) for x in seqs],device="cuda")
            with torch.inference_mode():
                logits=net(input_ids=ids,attention_mask=mask,position_ids=(mask.cumsum(1)-1).clamp(min=0),
                    use_cache=False,logits_to_keep=1).logits[:,-1,[v[0] for v in letters[:n]]].float()
                require(torch.isfinite(logits).all().item(),"nonfinite")
                z=logits.cpu().tolist()
            torch.cuda.synchronize()
            elapsed=perf_counter()-start
            b=len(log["batches"])
            log["batches"].append(dict(view=view,seconds=elapsed,tokens=sum(map(len,seqs)),
                padded=ids.numel(),positions=len(seqs)))
            for j,k in enumerate(group):
                require(len(encoded[k])==n,k)
                log["records"][k]=dict(scores=z[j*n:(j+1)*n],ids=sha(encoded[k]),batch=b)
            if i%30==0:
                print(model,view,i+1,len(batches),flush=True)
        print(model,view,"done",flush=True)
    log["peak_bytes"]=torch.cuda.max_memory_allocated()
    require(set(log["records"])==set(data),"partial")
    save(path,log,compact=True)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("model",choices=read("../models.json"))
    p.add_argument("stage",choices=["rank","read"])
    p.add_argument("cache",type=Path)
    p.add_argument("--out",type=Path,default=Path("rerun"))
    p.add_argument("--preflight",action="store_true")
    a=p.parse_args()
    run(a.model,a.stage,a.cache,ROOT/a.out/(a.model+"-"+a.stage+".json"),a.preflight)
