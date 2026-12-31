"""Frozen local generation. No task labels or panel metadata enter this process."""
import importlib.metadata
from time import perf_counter
from itertools import permutations
from chats import load,interface
from study import *

ARMS=("off","full","generated")


def run(m,d,dest):
    start=perf_counter()
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig,RepetitionPenaltyLogitsProcessor
    require(m in MODELS and not (dest/(m+".json")).exists(),"model or output")
    protocol=check("protocol")
    tokenizer,vocab,ids,z=load(m,d)
    require(z==read("tokens/"+m+".json"),"token signatures")
    digits=z["digits"]
    torch.manual_seed(91103)
    model=AutoModelForCausalLM.from_pretrained(interface.location(m),dtype=torch.bfloat16,attn_implementation="sdpa",
         device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
         load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)).eval().requires_grad_(False)
    pad=tokenizer.pad_token_id if tokenizer.pad_token_id is not None else tokenizer.eos_token_id
    stop=model.generation_config.eos_token_id
    if not isinstance(stop,list):
        stop=[stop]
    torch.cuda.synchronize()
    data={}
    elapsed=dict.fromkeys(ARMS,0.)
    log=dict(model=m,protocol=protocol,pad=pad,stop=stop,device=torch.cuda.get_device_name(),
             native=model.generation_config.repetition_penalty,versions={v:importlib.metadata.version(v) for v in
             ("torch","transformers","tokenizers","accelerate","bitsandbytes","numpy")},
             cuda=torch.version.cuda,python=sys.version.split()[0],setup=round(perf_counter()-start,5))
    ordering=list(permutations(ARMS))
    num=0
    with torch.inference_mode():
        for batch,g in enumerate(interface.batches(ids)):
            w=max(len(ids[k])for k in g)
            num+=len(g)*w
            x=torch.tensor([[pad]*(w-len(ids[k]))+ids[k]for k in g],device="cuda")
            a=torch.tensor([[0]*(w-len(ids[k]))+[1]*len(ids[k])for k in g],device="cuda")
            for arm in ordering[batch%len(ordering)]:
                now=perf_counter()
                extra={}
                if arm=="generated":
                    extra["logits_processor"]=[RepetitionPenaltyLogitsProcessor(1.1,prompt_ignore_length=w)]
                output=model.generate(input_ids=x,attention_mask=a,do_sample=False,num_beams=1,max_new_tokens=12,
                     use_cache=True,pad_token_id=pad,temperature=None,top_k=None,top_p=None,
                     repetition_penalty=1.1 if arm=="full" else 1.0,**extra,
                     output_logits=True,output_scores=True,return_dict_in_generate=True)
                raw=output.logits[0].float()
                scores=output.scores[0].float()
                require(torch.equal(scores.argmax(-1),output.sequences[:,w]),"greedy")
                raw_z=raw.logsumexp(-1).tolist()
                post_z=scores.logsumexp(-1).tolist()
                for k,row,pre,post,r0,r1 in zip(g,output.sequences[:,w:].tolist(),raw[:,digits].tolist(),
                                               scores[:,digits].tolist(),raw_z,post_z):
                    n=next((i+1 for i,c in enumerate(row) if c in stop),len(row))
                    rec=data.setdefault(k,{"raw":[pre,r0]})
                    require(rec["raw"]==[pre,r0],"first step drift")
                    rec[arm]=[vocab.decode(row[:n],skip_special_tokens=True),row[:n],post,r1]
                del raw,scores,output
                torch.cuda.synchronize()
                elapsed[arm]+=perf_counter()-now
            if batch%40==0:
                print(m,len(data),len(ids),round(perf_counter()-start,1),flush=True)
    log.update(answers=data,wall=round(perf_counter()-start,5),peak=torch.cuda.max_memory_allocated(),padded=num,
               times={k:round(t,5)for k,t in elapsed.items()})
    save(dest/(m+".json"),log)
    print(m,len(data),log["wall"],log["times"],flush=True)


if __name__=="__main__":
    run(sys.argv[1],Path(sys.argv[2]).resolve(),Path(sys.argv[3]).resolve() if len(sys.argv)>3 else HOME/"raw")
