"""Frozen inference. The runner consumes opaque IDs and prompts, never labels or private traces."""
import os
import importlib.metadata
from time import perf_counter
from tasks import CANDIDATES, SYSTEM, DEPTHS
from common import *


def location(m):
    name,revision=read("../models.json")[m]
    local=Path("models")/name.split("/")[-1]/revision
    hub=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/revision
    return Path(os.environ.get("VERISEC_"+m,local if local.is_dir() else hub))


def tokens(m,d):
    from transformers import AutoTokenizer
    from tokenizers import Tokenizer
    src=location(m)
    tokenizer=AutoTokenizer.from_pretrained(src,local_files_only=True)
    raw=Tokenizer.from_file(str(src/"tokenizer.json"))
    ids=lambda x:raw.encode(x,add_special_tokens=False).ids
    stop=tokenizer.eos_token_id
    choices=[ids(t)+[stop] for t in CANDIDATES]
    require(all(len(v)==3 for v in choices),"candidate segments")
    packet=read(d/"packet.json")
    require(sha(packet)==read("packet.lock.json")["packet"],"packet drift")
    items=packet["prompts"]
    encoded={}
    for k,p in items.items():
        text=tokenizer.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=p["user"])],
                                           tokenize=False,add_generation_prompt=True)
        z=ids(text)
        require(0<len(z)<850 and text==raw.decode(z,skip_special_tokens=False),"chat")
        if p["word"]:
            require(all(ids(text+v)+[stop]==z+c for v,c in zip(CANDIDATES,choices)),"answer boundary")
        encoded[k]=z
    return tokenizer,raw,packet,encoded,choices


def groups(rows):
    group=[]
    for k in sorted(rows,key=lambda k:(len(rows[k]),k)):
        if group and (len(group)==10 or len(rows[k])*(len(group)+1)>2100):
            yield group
            group=[]
        group.append(k)
    if group:
        yield group


def run(m,d,outdir):
    start=perf_counter()
    dest=ROOT/outdir
    path=dest/(m+".json")
    gram=dest/(m+".f32")
    require(m in MODELS and not path.exists() and not gram.exists(),"output or model")
    commitment=check("protocol")
    import torch
    import numpy as np
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    tokenizer,tok,packet,ids,options=tokens(m,d)
    items=packet["prompts"]
    torch.manual_seed(610073)
    model=AutoModelForCausalLM.from_pretrained(location(m),dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    pad=tokenizer.pad_token_id if tokenizer.pad_token_id is not None else tokenizer.eos_token_id
    eos=model.generation_config.eos_token_id
    stop=eos if isinstance(eos,list) else [eos]
    indices=[round(v*model.config.num_hidden_layers) for v in DEPTHS]
    log=dict(model=m,protocol=commitment,device=torch.cuda.get_device_name(),cuda=torch.version.cuda,
             python=sys.version.split()[0],versions={v:importlib.metadata.version(v) for v in
             ("torch","transformers","tokenizers","accelerate","bitsandbytes","numpy")},layers=indices,
             width=model.config.hidden_size,choices=options,
             inputs={k:[len(z),sha(z)] for k,z in ids.items()},
             free={},scores={},times={},setup=perf_counter()-start)
    def batches(data,phase):
        count=padding=0
        t=perf_counter()
        for j,g in enumerate(groups(data)):
            w=max(len(data[k]) for k in g)
            x=torch.tensor([[pad]*(w-len(data[k]))+data[k] for k in g],device="cuda")
            a=torch.tensor([[0]*(w-len(data[k]))+[1]*len(data[k]) for k in g],device="cuda")
            yield g,x,a,w,(a.cumsum(-1)-1).clamp_min(0)
            count+=len(g)
            padding+=w*len(g)
            if j%40==0:
                print(m,phase,count,len(data),round(perf_counter()-start,1),flush=True)
        torch.cuda.synchronize()
        log["times"][phase]=dict(rows=count,padded=padding,elapsed=round(perf_counter()-t,5))

    features={}
    with torch.inference_mode():
        # No answer tokens, generated tokens, claim labels, trace observations or other rows' values
        # are appended to the representation pass. The value prompt has no numerical claim.
        for g,x,a,w,pos in batches({k:z for k,z in ids.items() if items[k]["keep"]},"hidden"):
            h=model.model(input_ids=x,attention_mask=a,position_ids=pos,use_cache=False,output_hidden_states=True)
            embedding=torch.stack([h.hidden_states[i][:,-1,:] for i in indices],dim=1).float().cpu().numpy()
            del h
            features.update(zip(g,embedding))
        for g,x,a,w,pos in batches(ids,"open"):
            y=model.generate(input_ids=x,attention_mask=a,do_sample=False,num_beams=1,max_new_tokens=12,
                             use_cache=True,pad_token_id=pad,temperature=None,top_k=None,top_p=None)
            for k,row in zip(g,y[:,w:].tolist()):
                n=next((i+1 for i,c in enumerate(row) if c in stop),len(row))
                log["free"][k]=[tok.decode(row[:n],skip_special_tokens=True),n]
        paths={(k,j):z+op[:-1] for k,z in ids.items() if items[k]["word"] for j,op in enumerate(options)}
        for g,x,a,w,pos in batches(paths,"sequence"):
            logits=model(input_ids=x,attention_mask=a,position_ids=pos,use_cache=False,logits_to_keep=3).logits
            indices_t=torch.tensor([options[j] for k,j in g],device="cuda")
            lp=logits.float().log_softmax(-1).gather(2,indices_t[:,:,None]).squeeze(-1).tolist()
            for (k,j),vec in zip(g,lp):
                log["scores"].setdefault(k,[None,None])[j]=vec

    # Store only uncentered pairwise cosines. They are sufficient to refit a normalized linear probe.
    kernels=[]
    for task in ("verdict","value"):
        keys=packet["order"][task]
        H=np.stack([features[k] for k in keys]).transpose(1,0,2).astype(np.float64)
        H/=np.linalg.norm(H,axis=-1,keepdims=True)
        kernels.append(H@H.transpose(0,2,1))
    data=np.asarray(kernels,dtype="<f4").tobytes(order="C")
    log.update(wall=round(perf_counter()-start,4),peak=torch.cuda.max_memory_allocated(),gram=sha(data))
    gram.parent.mkdir(exist_ok=True,parents=True)
    with gram.open("xb") as fp:
        fp.write(data)
    save(path,log,True)
    print(m,len(items),len(features),log["wall"],round(log["peak"]/2**30,2),flush=True)


if __name__=="__main__":
    m,d=sys.argv[1],Path(sys.argv[2]).resolve()
    if "--tokens" in sys.argv:
        _,_,_,x,c=tokens(m,d)
        print(m,len(x),max(map(len,x.values())),c,sha(x))
        if "--check" in sys.argv:
            log=read("raw/"+m+".json")
            require(log["inputs"]=={k:[len(z),sha(z)] for k,z in x.items()} and log["choices"]==c,"tokens")
    else:
        run(m,d,Path(sys.argv[3]) if len(sys.argv)>3 else Path("raw"))
