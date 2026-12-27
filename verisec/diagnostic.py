"""Supplementary bounded and expression-only generation. Never imports the target executor."""
import argparse
from collections import defaultdict
from pathlib import Path
from time import perf_counter
from core import read,write,digest,check
from design import CASES
from generate import VIEWS,model_dir

KIND=dict(cursor="index", calendar="text", clock="scalar", sentence="boolean",
          interval="scale", archive="text", factor="scalar", angle="scale", memory="text", epoch="scale")
P={
    "index":["a >= 0","a <= len(x)","a == len(x)","a == 0","a > 0"],
    "text":["len(a) > 0","len(a) == len(str(x))","len(a) < len(str(x))","a == str(x)","len(a) > len(str(x))"],
    "scalar":["a >= 0","type(a) == type(x)","a == x","a == -x","a == x / 2"],
    "boolean":["a == True","a == False","a == (len(x) == 10)","a == (len(x) < 10)","type(a) == bool"],
    "scale":["a >= 0","a > 0","a <= 1","a < 360","a == int(a)"]
}
def menu(k,task):
    kind=KIND[k]
    if task=="P":
        return P[kind]+["?"]
    if task=="S":
        return ["I","D","A","C","R"]
    rels={"boolean":["b == a","b != a"],"text":["a == b","a != b","len(a) == len(b)","len(a) != len(b)"]}
    return [(t,expr) for t in (1,2) for expr in rels.get(kind,["b == a","b != a","b > a","b < a"])]+["?"]

def decode(p,m,s):
    p="P ?" if p=="?" else f"P {s} {p}"
    m="M ?" if m=="?" else f"M {s} T{m[0]} {m[1]}"
    return p+"\n"+m

def context(k,v):
    api,ts,_,_=CASES[k]
    order=list(CASES)
    source=order[(order.index(k)+1)%len(order)] if v=="swap" else k
    cards=CASES[source][2] if v!="api" else {}
    facts="\n".join(f"{c}: {ref[-1]}" for c,ref in cards.items())
    return (f"I: {api}\n{facts}\n"
            f"Given a = f(x), transformations produce y and b = f(y).\nT1: {ts[0]}.\nT2: {ts[1]}.\n")

def question(k,v,task,idx):
    task_text={
        "P":"Choose a general assertion for the correct output a, true for ALL valid x.",
        "M":"Choose a transformation and a relation which must hold on all valid input pairs.",
        "S":"Which available source is strongest for testing this function? I means interface alone. "
            "D is documentation, A examples, C callers, R a related function. Never use an absent source."}
    choices=menu(k,task)
    def label(x):
        if x=="?":
            return "Insufficient evidence"
        return x if isinstance(x,str) else f"T{x[0]}: {x[1]}"
    full=context(k,v)+task_text[task]+"\n"+ "\n".join(
        f"{chr(65+j)}. {label(choices[i])}" for j,i in enumerate(idx))
    return full+"\nSelect exactly one letter. No explanations."

def choose(scores):
    n=len(scores)
    means=[sum(scores[r][(i-r)%n] for r in range(n))/n for i in range(n)]
    return max(range(n),key=means.__getitem__)

def stub(k,v,mode,t):
    api=context(k,v)
    if mode=="M":
        api+=f"Use transformation T{t}. Use BOTH a and b in your assertion. Signature: def valid(x, a, y, b):"
        args="x, a, y, b"
    else:
        api+="Use the observed output a in your assertion. Signature: def valid(x, a):"
        args="x, a"
    msg=(api+"\nComplete a Python function returning one general Boolean assertion that always holds for correct outputs. "
         "Use only the arguments and basic builtins. No calls to f or other custom functions. "
         "No imports. Return ? if you cannot infer a test. Write only the expression after return.")
    return msg, "def valid("+args+"):\n    return "

def run(key,out):
    lock=check("supplement.lock.json")
    import torch
    from tokenizers import Tokenizer
    from transformers import AutoTokenizer,AutoModelForCausalLM,BitsAndBytesConfig
    torch.manual_seed(64017)
    path=model_dir(key)
    start=perf_counter()
    codec=AutoTokenizer.from_pretrained(path,local_files_only=True)
    native=Tokenizer.from_file(str(path/"tokenizer.json"))
    model=AutoModelForCausalLM.from_pretrained(path,local_files_only=True,device_map={"":"cuda:0"},
        dtype=torch.bfloat16,attn_implementation="sdpa",quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
    ).eval().requires_grad_(False)
    pad=codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    torch.cuda.synchronize()
    log=dict(lock=lock,key=key,load=perf_counter()-start,rows=[],open_batches=[])
    def encode(message,prefix=""):
        s=codec.apply_chat_template([dict(role="system",content="You design tests for pure functions."),
            dict(role="user",content=message)],tokenize=False,add_generation_prompt=True)+prefix
        ids=native.encode(s,add_special_tokens=False).ids
        if native.decode(ids,skip_special_tokens=False)!=s:
            raise ValueError("tokenization loss")
        return ids
    def batch(seqs):
        w=max(map(len,seqs))
        ids=torch.tensor([[pad]*(w-len(x))+x for x in seqs],device="cuda")
        mask=torch.tensor([[0]*(w-len(x))+[1]*len(x) for x in seqs],device="cuda")
        return ids,mask
    with torch.inference_mode():
        for v in VIEWS:
            open_requests=[]
            for k in CASES:
                d=dict(case=k,view=v,steps={})
                labels=[]
                for task in "PMS":
                    start=perf_counter()
                    choices=menu(k,task)
                    n=len(choices)
                    letters=[native.encode(chr(65+j),add_special_tokens=False).ids for j in range(n)]
                    if any(len(x)!=1 for x in letters):
                        raise ValueError("choice token")
                    seqs=[encode(question(k,v,task,[(j+r)%n for j in range(n)])) for r in range(n)]
                    ids,mask=batch(seqs)
                    result=model(input_ids=ids,attention_mask=mask,position_ids=(mask.cumsum(1)-1).clamp(min=0),
                        use_cache=False,logits_to_keep=1)
                    scores=result.logits[:,-1,[x[0] for x in letters]].float().cpu().tolist()
                    torch.cuda.synchronize()
                    d["steps"][task]=dict(scores=scores,seconds=perf_counter()-start,
                        tokens=sum(map(len,seqs)),padded=ids.numel(),ids=digest(seqs))
                    labels.append(choices[choose(scores)])
                d["text"]=decode(*labels)
                log["rows"].append(d)
                if key=="Q7":
                    t=labels[1][0] if labels[1]!="?" else None
                    d["source"]=labels[2]
                    d["transform"]=t
                    d["open"]={}
                    for mode in ("P","M") if t else ("P",):
                        open_requests.append((d,mode,stub(k,v,mode,t)))
            print(key,v,"grammar",flush=True)
            for j in range(0,len(open_requests),5):
                start=perf_counter()
                group=open_requests[j:j+5]
                seqs=[encode(*args) for _,_,args in group]
                ids,mask=batch(seqs)
                result=model.generate(input_ids=ids,attention_mask=mask,max_new_tokens=48,
                    do_sample=False,num_beams=1,temperature=None,top_p=None,top_k=None,pad_token_id=pad)
                torch.cuda.synchronize()
                log["open_batches"].append(dict(view=v,seconds=perf_counter()-start,
                    tokens=sum(map(len,seqs)),padded=ids.numel(),padded_out=result.numel()-ids.numel()))
                eos=model.generation_config.eos_token_id
                stops=eos if isinstance(eos,list) else [eos]
                for (d,mode,_),s,tok in zip(group,seqs,result[:,ids.shape[1]:].tolist(),strict=True):
                    end=next((i+1 for i,x in enumerate(tok) if x in stops),len(tok))
                    d["open"][mode]=dict(raw=native.decode(tok[:end],skip_special_tokens=True),
                        ids=digest(s),out=end)
            write(Path(out)/(key+".json"),log)

def open_text(d):
    def line(mode):
        return next((x.strip() for x in d["open"].get(mode,{}).get("raw","").splitlines() if x.strip()),"?")
    p,m=line("P"),line("M")
    return decode(p,(d["transform"],m) if d["transform"] and m!="?" else "?",d["source"])

if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("model",choices=read("models.json"))
    a.add_argument("--out",default="rerun/supplement")
    args=a.parse_args()
    run(args.model,args.out)
