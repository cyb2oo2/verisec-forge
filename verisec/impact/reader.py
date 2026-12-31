"""Interface calibration, deterministic generation, and raw score capture."""
from cohort import *
from time import perf_counter
import os
import importlib.metadata
import re

MODELS=("Q7","Q3","N2","DS")
PINS={**{m:read("../models.json")[m]for m in ("Q7","DS")},
      "Q3":["Qwen/Qwen2.5-Coder-3B-Instruct","488639f1ff808d1d3d0ba301aef8c11461451ec5"],
      "N2":["Qwen/Qwen3.5-2B","15852e8c16360a2fea060d615a32b45270f8a8fc"]}
STYLES=("plain","prefix","completion")
SYSTEM="Follow the question and keep your answer brief."


def location(m):
    name,rev=PINS[m]
    local=Path("models")/name.split("/")[-1]/rev
    hub=Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/","--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+m,local if local.is_dir() else hub))


def controls(split):
    require(split in ("dev","test"),"set")
    rows={}
    for i in range(20):
        j=i+20*(split=="test")
        a=(j*7+3+j//10*3)%10
        b=(j*3+4)%10
        other=(a+1+j%9)%10
        if j%2:
            z=f"{a+b} - {b}"
        else:
            z=f"{a-a//2} + {a//2}"
        x=[j%10,j//10,other,b]
        for task,body in (("copy",f"return {a}"),("math",f"return {z}"),
                          ("write",f"u = {other}\n    u = {a}\n    return u" if i<10 else f"u = {a}\n    v = {other}\n    return u")):
            src=f"def evaluate(items):\n    {body}"
            k=sha(["calibration",split,task,i])[:16]
            rows[k]=[src,x,task,a]
    return rows


def parse(text,strict=False):
    if not text.strip():
        return
    s=text.strip() if strict else text.strip().splitlines()[0].strip()
    m=re.fullmatch(r"([+-]?[0-9]{1,6})\.?",s)
    return int(m[1]) if m else None


def calibration(data,split):
    c=Counter()
    for k,(_,_,task,y)in controls(split).items():
        text=data[k][0]
        pred=parse(text)
        c["valid"]+=int(pred is not None)
        c["whole"]+=int(parse(text,True)is not None)
        c[task]+=int(pred==y)
    return dict(**c,passed=bool(c["valid"]>=54 and c["copy"]>=19 and c["write"]>=16 and c["math"]>=16))


def chosen(m):
    data=read("dev/"+m+".json")["answers"]
    for style in STYLES:
        if calibration({k:data[style+"-"+k] for k in controls("dev")},"dev")["passed"]:
            return style
    return STYLES[0]


def resources(m):
    from transformers import AutoTokenizer
    from tokenizers import Tokenizer
    loc=location(m)
    tokenizer=AutoTokenizer.from_pretrained(loc,local_files_only=True)
    vocab=Tokenizer.from_file(str(loc/"tokenizer.json"))
    ids=lambda x:vocab.encode(x,add_special_tokens=False).ids
    digit=[ids(str(i)) for i in range(10)]
    require(all(len(d)==1 for d in digit)and len({d[0]for d in digit})==10,"single digits")
    return tokenizer,vocab,ids,[d[0] for d in digit]


def question(src,x,style):
    if style=="completion":
        return f"{src}\n\nprint(evaluate({x}))\n# Output: "
    return f"Python function\n{src}\n\nWhat integer does evaluate({x}) return? Give only the integer."


def prepare(m,res,src,x,style):
    tokenizer,vocab,ids,digits=res
    text=question(src,x,style)
    if style!="completion":
        text=tokenizer.apply_chat_template([dict(role="system",content=SYSTEM),dict(role="user",content=text)],
            tokenize=False,add_generation_prompt=True,**({"enable_thinking":False} if m=="N2" else {}))
        if style=="prefix":
            text+="The returned integer is "
    z=ids(text)
    require(vocab.decode(z,skip_special_tokens=False)==text and 0<len(z)<850,"prompt")
    require(all(ids(text+str(j))==z+[d]for j,d in enumerate(digits)),"digit boundary")
    return z


def batches(ids):
    group=[]
    for k in sorted(ids,key=lambda k:(len(ids[k]),k)):
        if group and (len(group)==12 or len(ids[k])*(len(group)+1)>2304):
            yield group
            group=[]
        group.append(k)
    if group:
        yield group


def run(m,res,ids,dest,pin,start):
    import torch
    from transformers import AutoModelForCausalLM,BitsAndBytesConfig
    require(not dest.exists(),"output exists")
    tk,vocab,_,digits=res
    pad=tk.pad_token_id if tk.pad_token_id is not None else tk.eos_token_id
    torch.manual_seed(77018)
    kwargs={}
    if m=="Q7":
        kwargs["quantization_config"]=BitsAndBytesConfig(load_in_4bit=True,bnb_4bit_quant_type="nf4",
                                                         bnb_4bit_compute_dtype=torch.bfloat16)
    model=AutoModelForCausalLM.from_pretrained(location(m),dtype=torch.bfloat16,local_files_only=True,
                    attn_implementation="sdpa",device_map={"":"cuda:0"},**kwargs).eval().requires_grad_(False)
    stop=model.generation_config.eos_token_id or tk.eos_token_id
    if not isinstance(stop,list):
        stop=[stop]
    torch.cuda.synchronize()
    setup=perf_counter()-start
    answers={}
    log=dict(model=m,pin=PINS[m],study=pin,setup=round(setup,5),pad=pad,stop=stop,digits=digits,
             device=torch.cuda.get_device_name(),cuda=torch.version.cuda,python=sys.version.split()[0],
             versions={v:importlib.metadata.version(v)for v in ("torch","transformers","tokenizers","accelerate","bitsandbytes","numpy")},
             format="nf4" if m=="Q7" else "bf16",tokens=sha(ids))
    total=0
    with torch.inference_mode():
        for ix,g in enumerate(batches(ids)):
            w=max(len(ids[k])for k in g)
            total+=w*len(g)
            x=torch.tensor([[pad]*(w-len(ids[k]))+ids[k]for k in g],device="cuda")
            a=torch.tensor([[0]*(w-len(ids[k]))+[1]*len(ids[k])for k in g],device="cuda")
            output=model.generate(input_ids=x,attention_mask=a,do_sample=False,num_beams=1,max_new_tokens=8,
                    use_cache=True,pad_token_id=pad,eos_token_id=stop,temperature=None,top_p=None,top_k=None,
                    repetition_penalty=1.0,output_logits=True,output_scores=True,return_dict_in_generate=True)
            scores=output.logits[0].float()
            require(torch.equal(scores,output.scores[0].float()),"nonempty processors")
            require(torch.equal(scores.argmax(-1),output.sequences[:,w]),"greedy")
            for k,row,r,z in zip(g,output.sequences[:,w:].tolist(),scores[:,digits].tolist(),scores.logsumexp(-1).tolist()):
                n=next((i+1 for i,c in enumerate(row)if c in stop),len(row))
                answers[k]=[vocab.decode(row[:n],skip_special_tokens=True),row[:n],r,z]
            del scores,output
            if ix%35==0:
                print(m,len(answers),len(ids),round(perf_counter()-start,1),flush=True)
    torch.cuda.synchronize()
    log.update(answers=answers,padded=total,peak=torch.cuda.max_memory_allocated(),wall=round(perf_counter()-start,5))
    save(dest,log)
    print(m,len(answers),log["wall"],flush=True)


def development(m,dest):
    start=perf_counter()
    res=resources(m)
    ids={a+"-"+k:prepare(m,res,src,x,a)for a in STYLES for k,(src,x,*_)in controls("dev").items()}
    require(len({tuple(z)for z in ids.values()})==180,"dev chats")
    run(m,res,ids,dest,"dev",start)
    data=read(dest)["answers"]
    for s in STYLES:
        print(m,s,calibration({k:data[s+"-"+k]for k in controls("dev")},"dev"),flush=True)


if __name__=="__main__":
    m=sys.argv[1]
    development(m,(Path(sys.argv[2]).resolve()if len(sys.argv)>2 else HOME/"dev")/(m+".json"))
