"""Practical prefill-only test selector. The supplied code is tokenized as text, never executed."""
import argparse
import json
from reader import *
from prioritize import shift


def export(folder,dest):
    from panel import key
    calls=read(folder.resolve()/"packet.json")
    require(sha(calls)==read("manifest.json")["packet"],"inputs")
    with dest.open("xb") as fp:
        for s in read("panel.json")["selected"]:
            for i in range(16):
                a,b=[key(s["tag"],i,"full",j)for j in range(2)]
                fp.write(encode(dict(group=s["unit"],id=a,old=calls[a][0],new=calls[b][0],input=calls[a][1]))+b"\n")


def validate(lines):
    data={}
    versions={}
    for row in lines:
        x=json.loads(row)
        require(set(x)=={"group","id","old","new","input"},"fields")
        require(all(type(x[n])is str and 0<len(x[n])<=2500 for n in ("group","id","old","new")),"strings")
        require(type(x["input"])is list and 0<len(x["input"])<=64 and
                all(type(t)is int and abs(t)<10**9 for t in x["input"]),"integer inputs")
        k=x["id"]
        require(k not in data,"duplicate ID")
        pair=(x["old"],x["new"])
        require(versions.setdefault(x["group"],pair)==pair,"mixed versions")
        data[k]=x
    require(0<len(data)<=10000,"number of cases")
    return data


def score_file(path,dest,k):
    require(not dest.exists() and k>0,"new destination and positive budget")
    start=perf_counter()
    tasks=validate(path.read_bytes().splitlines())
    require(min(Counter(x["group"]for x in tasks.values()).values())>=k,"budget exceeds group")
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    torch.manual_seed(77018)
    m="Q7"
    res=resources(m)
    pad=res[0].pad_token_id
    net=AutoModelForCausalLM.from_pretrained(location(m),dtype=torch.bfloat16,local_files_only=True,
        attn_implementation="sdpa",device_map={"":"cuda:0"},quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)).eval().requires_grad_(False)
    torch.cuda.synchronize()
    loaded=perf_counter()
    ids={(t,v):prepare(m,res,r[v],r["input"],"plain") for t,r in tasks.items()for v in ("old","new")}
    ready=perf_counter()
    raw={}
    with torch.inference_mode():
        for ix,g in enumerate(batches(ids)):
            w=max(len(ids[t])for t in g)
            x=torch.tensor([[pad]*(w-len(ids[t]))+ids[t]for t in g],device="cuda")
            a=torch.tensor([[0]*(w-len(ids[t]))+[1]*len(ids[t])for t in g],device="cuda")
            logits=net(input_ids=x,attention_mask=a,position_ids=(a.cumsum(-1)-1).clamp_min(0),
                       use_cache=False,logits_to_keep=1).logits[:,-1,:].float()
            for t,v,z in zip(g,logits[:,res[3]].tolist(),logits.logsumexp(-1).tolist()):
                raw[t]=[v,z]
            if ix%30==0:
                print("Prefill",len(raw),len(ids),flush=True)
    torch.cuda.synchronize()
    ranked=defaultdict(list)
    for t,x in tasks.items():
        a,b=raw[t,"old"],raw[t,"new"]
        ranked[x["group"]].append(dict(id=t,score=shift(a,b),old=a,new=b))
    for group,rows in ranked.items():
        rows.sort(key=lambda r:(-r["score"],r["id"]))
    now=perf_counter()
    report=dict(model=PINS[m],k=k,groups=dict(ranked),selected={g:[r["id"]for r in z[:k]] for g,z in ranked.items()},
                input=sha(path.read_bytes()),setup=round(loaded-start,6),prepare=round(ready-loaded,6),
                forward_and_rank=round(now-ready,6),wall=round(now-start,6),peak=torch.cuda.max_memory_allocated(),
                device=torch.cuda.get_device_name())
    save(dest.resolve(),report)
    print(len(tasks),"tests ranked",report["wall"],"s")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("export","rank"))
    cli.add_argument("source",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("-k",type=int,default=4)
    args=cli.parse_args()
    if args.action=="export":
        export(args.source,args.output)
    else:
        score_file(args.source,args.output,args.k)
