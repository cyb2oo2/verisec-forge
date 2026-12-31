"""Exploratory 2x2 decoder localization. Identify inert digits from user text alone."""
from time import perf_counter
import re
from chats import interface,load
from study import *


def marked(prompt,tokens,digits):
    match=re.search(r"\n    aux = \(([0-9]), ([0-9])\)\n",prompt)
    if not match:
        return []
    ids=[digits[int(s)]for s in match.groups()]
    require(len(set(ids))==2 and all(tokens.count(i)==1 for i in ids),"non-unique digit")
    return ids


class Include:
    def __init__(self,mark,width):
        from transformers import RepetitionPenaltyLogitsProcessor
        self.mark=mark
        self.full=RepetitionPenaltyLogitsProcessor(1.1)
        self.generated=RepetitionPenaltyLogitsProcessor(1.1,prompt_ignore_length=width)
        self.slots=True
        self.mask=None

    def __call__(self,input_ids,scores):
        import torch
        if self.mask is None:
            self.mask=torch.zeros_like(scores,dtype=torch.bool)
            for i,ids in enumerate(self.mark):
                if ids:
                    self.mask[i,ids]=True
        both=self.full(input_ids,scores.clone())
        gen=self.generated(input_ids,scores.clone())
        return torch.where(self.mask if self.slots else ~self.mask,both,gen)


def run(d,dest):
    start=perf_counter()
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    pin=check("scope")
    check("protocol")
    m="Q7"
    require(not dest.exists(),"output exists")
    _,vocab,ids,sig=load(m,d)
    require(sig==read("tokens/Q7.json"),"signatures")
    digits=sig["digits"]
    prompts=read(d/"packet.json")
    tags={k:marked(v,ids[k],digits)for k,v in prompts.items()}
    require(sum(bool(x)for x in tags.values())==2048,"slots")
    torch.manual_seed(91103)
    model=AutoModelForCausalLM.from_pretrained(interface.location(m),dtype=torch.bfloat16,attn_implementation="sdpa",
         device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
         load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)).eval().requires_grad_(False)
    pad=read("raw/Q7.json")["pad"]
    stop=model.generation_config.eos_token_id
    if not isinstance(stop,list):
        stop=[stop]
    torch.cuda.synchronize()
    data={}
    elapsed=dict(slots=0.,rest=0.)
    with torch.inference_mode():
        for batch,g in enumerate(interface.batches(ids)):
            w=max(len(ids[k])for k in g)
            x=torch.tensor([[pad]*(w-len(ids[k]))+ids[k]for k in g],device="cuda")
            a=torch.tensor([[0]*(w-len(ids[k]))+[1]*len(ids[k])for k in g],device="cuda")
            processor=Include([tags[k]for k in g],w)
            for arm in ("slots","rest")[::1-2*(batch%2)]:
                now=perf_counter()
                processor.slots=arm=="slots"
                output=model.generate(input_ids=x,attention_mask=a,do_sample=False,num_beams=1,max_new_tokens=12,
                     use_cache=True,pad_token_id=pad,temperature=None,top_k=None,top_p=None,
                     repetition_penalty=1.0,logits_processor=[processor],
                     output_logits=True,output_scores=True,return_dict_in_generate=True)
                raw=output.logits[0].float()
                scores=output.scores[0].float()
                require(torch.equal(scores.argmax(-1),output.sequences[:,w]),"greedy")
                for k,row,pre,post,r0,r1 in zip(g,output.sequences[:,w:].tolist(),raw[:,digits].tolist(),
                                               scores[:,digits].tolist(),raw.logsumexp(-1).tolist(),scores.logsumexp(-1).tolist()):
                    n=next((i+1 for i,c in enumerate(row) if c in stop),len(row))
                    rec=data.setdefault(k,{"raw":[pre,r0]})
                    require(rec["raw"]==[pre,r0],"first step drift")
                    rec[arm]=[vocab.decode(row[:n],skip_special_tokens=True),row[:n],post,r1]
                del raw,scores,output
                torch.cuda.synchronize()
                elapsed[arm]+=perf_counter()-now
            if batch%40==0:
                print("Scope",len(data),len(ids),round(perf_counter()-start,1),flush=True)
    save(dest,dict(model=m,scope=pin,wall=round(perf_counter()-start,5),peak=torch.cuda.max_memory_allocated(),
         answers=data,times={a:round(t,5)for a,t in elapsed.items()}))
    print("Saved",len(data),"paired runs",flush=True)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve()if len(sys.argv)>2 else HOME/"raw/scope.json")
