"""Frozen local reader for blinded independent integer questions."""
import importlib.metadata
import os
from time import perf_counter
from make import SYSTEM,MODELS
from base import *


def location(m):
    name,revision=read("../models.json")[m]
    local=Path("models")/name.split("/")[-1]/revision
    hub=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/revision
    return Path(os.environ.get("VERISEC_"+m,local if local.is_dir() else hub))


def tokenize(m,packet):
    from transformers import AutoTokenizer
    from tokenizers import Tokenizer
    src=location(m)
    tokenizer=AutoTokenizer.from_pretrained(src,local_files_only=True)
    vocab=Tokenizer.from_file(str(src/"tokenizer.json"))
    ids=lambda x:vocab.encode(x,add_special_tokens=False).ids
    digits=[ids(str(d)) for d in range(10)]
    require(all(len(a)==1 for a in digits) and len({a[0]for a in digits})==10,"single digit")
    digit_ids=[s[0] for s in digits]
    prepared={}
    for k,user in packet.items():
        text=tokenizer.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=user)],
                                           tokenize=False,add_generation_prompt=True)
        z=ids(text)
        require(0<len(z)<850 and text==vocab.decode(z,skip_special_tokens=False),"messages")
        require(all(ids(text+str(d))==z+c for d,c in enumerate(digits)),"digit boundary")
        prepared[k]=z
    require(len({tuple(v)for v in prepared.values()})==len(prepared),"token alias")
    return tokenizer,vocab,prepared,digit_ids


def batches(rows,single=False):
    group=[]
    for k in sorted(rows,key=lambda k:(len(rows[k]),k)):
        if group and (single or len(group)==12 or len(rows[k])*(len(group)+1)>2400):
            yield group
            group=[]
        group.append(k)
    if group:
        yield group


def signatures(m,ids,digits):
    return dict(model=m,packet=read("packet.lock.json")["packet"],digits=digits,
                prompts={k:[len(v),sha(v)] for k,v in ids.items()})


def run(m,d,dest,single=False):
    start=perf_counter()
    require(m in MODELS,"model")
    packet=read(d/"packet.json")
    require(sha(packet)==read("packet.lock.json")["packet"],"prompt packet")
    tokenizer,vocab,ids,digits=tokenize(m,packet)
    log=signatures(m,ids,digits)
    if "--tokens" in sys.argv:
        print(m,len(ids),max(map(len,ids.values())),digits,sha(log))
        if "--save" in sys.argv:
            save("tokens/"+m+".json",log)
        else:
            require(log==read("tokens/"+m+".json"),"token drift")
        return
    require(log==read("tokens/"+m+".json"),"token drift")
    require(not (dest/(m+".json")).exists(),"output already exists")
    log.update(protocol=check("protocol"))
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    torch.manual_seed(704531)
    model=AutoModelForCausalLM.from_pretrained(location(m),dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
            load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    pad=tokenizer.pad_token_id if tokenizer.pad_token_id is not None else tokenizer.eos_token_id
    eos=model.generation_config.eos_token_id
    stop=eos if isinstance(eos,list) else [eos]
    log.update(device=torch.cuda.get_device_name(),cuda=torch.version.cuda,python=sys.version.split()[0],
               versions={v:importlib.metadata.version(v) for v in
                         ("torch","transformers","tokenizers","accelerate","bitsandbytes","numpy")},
               answers={},single=single,setup=round(perf_counter()-start,4))
    length=0
    with torch.inference_mode():
        for batch,g in enumerate(batches(ids,single)):
            width=max(len(ids[k])for k in g)
            x=torch.tensor([[pad]*(width-len(ids[k]))+ids[k]for k in g],device="cuda")
            a=torch.tensor([[0]*(width-len(ids[k]))+[1]*len(ids[k])for k in g],device="cuda")
            result=model.generate(input_ids=x,attention_mask=a,do_sample=False,num_beams=1,max_new_tokens=12,
                      use_cache=True,pad_token_id=pad,temperature=None,top_k=None,top_p=None,
                      output_logits=True,return_dict_in_generate=True)
            lp=result.logits[0].float().log_softmax(-1)[:,digits].tolist()
            generated=result.sequences[:,width:].tolist()
            for k,row,scores in zip(g,generated,lp):
                n=next((i+1 for i,c in enumerate(row) if c in stop),len(row))
                text=vocab.decode(row[:n],skip_special_tokens=True)
                log["answers"][k]=[text,row[:n],scores]
            del result
            length+=width*len(g)
            if batch%50==0:
                print(m,len(log["answers"]),len(ids),round(perf_counter()-start,1),flush=True)
    torch.cuda.synchronize()
    log.update(wall=round(perf_counter()-start,4),peak=torch.cuda.max_memory_allocated(),padded=length)
    save(dest/(m+".json"),log)
    print(m,len(log["answers"]),log["wall"],round(log["peak"]/2**30,2),flush=True)


if __name__=="__main__":
    dest=Path(sys.argv[3]).resolve() if len(sys.argv)>3 and not sys.argv[3].startswith("--") else HOME/"raw"
    run(sys.argv[1],Path(sys.argv[2]).resolve(),dest,"--single" in sys.argv)
