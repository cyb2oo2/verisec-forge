"""Run adaptive tasks against local checkpoints with balanced label placements."""
from utils import read,ROOT,Path,require,sha,save,check
from prompts import ARMS,SYSTEM,jobs,update,orders,prompt
from family import pending
from time import perf_counter
import os
import sys
import argparse
import importlib.metadata


def location(m):
    name,rev=read("../models.json")[m]
    local=Path("models")/name.split("/")[-1]/rev
    cache=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+m,local if local.is_dir() else cache))


def render(codec,tok,tasks):
    out={}
    for k,(text,options) in tasks.items():
        ids=[]
        for order in orders(len(options)):
            rendered=prompt(text,options,order)
            s=codec.apply_chat_template([dict(role="system",content=SYSTEM),
                dict(role="user",content=rendered)],tokenize=False,add_generation_prompt=True)
            v=tok.encode(s,add_special_tokens=False).ids
            require(len(v)<=1800 and tok.decode(v,skip_special_tokens=False)==s,k)
            ids.append(v)
        out[k]=ids
    return out


def batches(enc):
    buckets={}
    for k,x in enc.items():
        arm=k.split("/")[-1] if "/" in k else "propose"
        buckets.setdefault((arm,len(x)),[]).append(k)
    for (arm,n),keys in buckets.items():
        buf=[]
        for k in sorted(keys,key=lambda k:(max(map(len,enc[k])),sha(k))):
            if buf and ((len(buf)+1)*n*max(map(len,enc[k]))>6000 or len(buf)*n>=20):
                yield arm,n,buf
                buf=[]
            buf.append(k)
        if buf:yield arm,n,buf


def run(m,folder,out,dry):
    from transformers import AutoTokenizer
    from tokenizers import Tokenizer
    source=location(m)
    codec=AutoTokenizer.from_pretrained(source,local_files_only=True)
    tok=Tokenizer.from_file(str(source/"tokenizer.json"))
    letters=[tok.encode(s,add_special_tokens=False).ids for s in "ABCDEFGHIJKL"]
    require(all(len(x)==1 for x in letters),"letters")
    data=pending(folder)
    path=ROOT/out/(m+".json")
    if not dry:
        require(not path.exists(),"already recorded")
        digest=check("tiled")
        import torch
        from transformers import AutoModelForCausalLM,BitsAndBytesConfig
        torch.manual_seed(71463)
        start=perf_counter()
        net=AutoModelForCausalLM.from_pretrained(source,dtype=torch.bfloat16,attn_implementation="sdpa",
            device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
                load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
            ).eval().requires_grad_(False)
        torch.cuda.synchronize()
        log=dict(model=m,lock=digest,python=sys.version.split()[0],device=torch.cuda.get_device_name(),
            cuda=torch.version.cuda,load=perf_counter()-start,versions={p:importlib.metadata.version(p)
            for p in ("torch","transformers","tokenizers","accelerate","bitsandbytes")},stages={})
    history={}
    pad=codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    for stage in ("propose","first","second","judge"):
        tasks=jobs(data,m,stage,history)
        if not tasks:continue
        enc=render(codec,tok,tasks)
        print(m,stage,len(enc),sum(map(len,enc.values())),max(len(z) for v in enc.values() for z in v),
              sum(len(z) for v in enc.values() for z in v),flush=True)
        if dry:
            update({k:dict(scores=[[0]*len(e)]*len(e)) for k,e in enc.items()},stage,history)
            continue
        traces=dict(prompts=sha(tasks),records={},batches=[])
        for b,(arm,n,group) in enumerate(batches(enc)):
            seqs=[seq for k in group for seq in enc[k]]
            width=max(map(len,seqs))
            start=perf_counter()
            scores=[]
            capacity=max(1,2500//width)
            for offset in range(0,len(seqs),capacity):
                tile=seqs[offset:offset+capacity]
                ids=torch.tensor([[pad]*(width-len(x))+x for x in tile],device="cuda")
                mask=torch.tensor([[0]*(width-len(x))+[1]*len(x) for x in tile],device="cuda")
                with torch.inference_mode():
                    logits=net(input_ids=ids,attention_mask=mask,position_ids=(mask.cumsum(1)-1).clamp(min=0),
                        use_cache=False,logits_to_keep=1).logits[:,-1,[v[0] for v in letters[:n]]].float()
                    require(torch.isfinite(logits).all().item(),"nonfinite")
                    scores.extend(logits.cpu().tolist())
                del ids,mask,logits
                if torch.cuda.memory_reserved()>7.4*2**30:
                    torch.cuda.empty_cache()
            torch.cuda.synchronize()
            traces["batches"].append(dict(arm=arm,seconds=perf_counter()-start,tokens=sum(map(len,seqs)),
                padded=len(seqs)*width,positions=len(seqs)))
            for j,k in enumerate(group):
                traces["records"][k]=dict(scores=scores[j*n:(j+1)*n],ids=sha(enc[k]),batch=b)
            if b%10==0:print(m,stage,b,arm,round(torch.cuda.memory_reserved()/2**30,1),round(sum(t["seconds"] for t in traces["batches"]),2),flush=True)
        require(set(traces["records"])==set(tasks),"missing")
        update(traces["records"],stage,history)
        log["stages"][stage]=traces
        save(folder/("partial-"+m+".json") if folder.is_absolute() else folder.resolve()/("partial-"+m+".json"),log,compact=True)
    if not dry:
        log.update(peak=torch.cuda.max_memory_allocated(),history=history)
        save(path,log,compact=True)
        print(m,"complete",flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("model",choices=ARMS)
    p.add_argument("cache",type=Path)
    p.add_argument("--out",type=Path,default=Path("rerun"))
    p.add_argument("--probe",action="store_true")
    a=p.parse_args()
    run(a.model,a.cache,a.out,a.probe)
