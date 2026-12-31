"""Paired, post-score audit. No training or labels. Two fixed decoding settings."""
from base import *
from infer import location,tokenize,batches,signatures
from time import perf_counter


def run(m,here,earlier,dest):
    start=perf_counter()
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    require(m in ("Q7","Q1"),"Qwen comparisons only")
    path=dest/(m+".json")
    require(not path.exists(),"new path")
    check("protocol")
    check("forecasts")
    model=AutoModelForCausalLM.from_pretrained(location(m),dtype=torch.bfloat16,attn_implementation="sdpa",
         device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
         load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)).eval().requires_grad_(False)
    default=model.generation_config.repetition_penalty
    require(default==1.1,"native repetition config")
    stop=model.generation_config.eos_token_id
    if not isinstance(stop,list):
        stop=[stop]
    log=dict(native=default,model=m,tasks={},plan=check("decoding"),setup=round(perf_counter()-start,4))
    for study,src in (("resume",here),("trace",earlier)):
        packet=read(src/"packet.json")
        require(sha(packet)==read(("../trace/" if study=="trace" else "")+"packet.lock.json")["packet"],"packet")
        if study=="trace":
            packet={k:v["user"]for k,v in packet["prompts"].items()}
        tokenizer,vocab,ids,digits=tokenize(m,packet)
        expected=read("../trace/raw/"+m+".json")["inputs"] if study=="trace" else read("tokens/"+m+".json")["prompts"]
        require(signatures(m,ids,digits)["prompts"]==expected,"chat drift")
        pad=tokenizer.pad_token_id
        if pad is None:
            pad=tokenizer.eos_token_id
        data={}
        t=perf_counter()
        with torch.inference_mode():
            for batch,g in enumerate(partition(ids,study)):
                width=max(len(ids[k])for k in g)
                x=torch.tensor([[pad]*(width-len(ids[k]))+ids[k]for k in g],device="cuda")
                a=torch.tensor([[0]*(width-len(ids[k]))+[1]*len(ids[k])for k in g],device="cuda")
                for penalty in ((1.1,1.0) if batch%2==0 else (1.0,1.1)):
                    out=model.generate(input_ids=x,attention_mask=a,do_sample=False,num_beams=1,max_new_tokens=12,
                           use_cache=True,pad_token_id=pad,temperature=None,top_k=None,top_p=None,
                           output_logits=True,output_scores=True,return_dict_in_generate=True,repetition_penalty=penalty)
                    logits=out.logits[0][:,digits].tolist()
                    scores=out.scores[0][:,digits].tolist()
                    require(out.sequences[:,width].tolist()==out.scores[0].argmax(-1).tolist(),"greedy")
                    for k,row,raw,adj in zip(g,out.sequences[:,width:].tolist(),logits,scores):
                        n=next((i+1 for i,z in enumerate(row) if z in stop),len(row))
                        rec=data.setdefault(k,dict(logits=raw,seen=[j for j,token in enumerate(digits) if token in ids[k]]))
                        require(rec["logits"]==raw,"initial logits changed across paired decodes")
                        rec[str(penalty)]=[vocab.decode(row[:n],skip_special_tokens=True),row[:n],adj]
                    del out
                if batch%50==0:
                    print(m,study,len(data),round(perf_counter()-start,1),flush=True)
        log["tasks"][study]=dict(records=data,wall=round(perf_counter()-t,4))
    log.update(wall=round(perf_counter()-start,4),peak=torch.cuda.max_memory_allocated())
    save(path,log)
    print(m,log["wall"],flush=True)


def partition(ids,study):
    if study=="resume":
        yield from batches(ids)
    else:
        group=[]
        for k in sorted(ids,key=lambda k:(len(ids[k]),k)):
            if group and (len(group)==10 or len(ids[k])*(len(group)+1)>2100):
                yield group
                group=[]
            group.append(k)
        if group:
            yield group


if __name__=="__main__":
    run(sys.argv[1],Path(sys.argv[2]).resolve(),Path(sys.argv[3]).resolve(),
        Path(sys.argv[4]).resolve() if len(sys.argv)>4 else HOME/"paired")
