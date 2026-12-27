"""Hypothesize once per interface. No access to observed values, test patches or labels."""
import argparse
import importlib.metadata
import os
from pathlib import Path
import sys
from time import perf_counter
from core import check, digest, read, write
from design import CASES

VIEWS = ["full","api","swap"]
LIMIT = 112
BATCH = 5
SYSTEM = "You write test oracles for pure functions. Return only the two requested lines of plain text."
def prompt(key,view):
    api, transforms, _, _ = CASES[key]
    keys = list(CASES)
    other = keys[(keys.index(key)+1)%len(keys)] if view=="swap" else key
    cards = CASES[other][2] if view!="api" else {}
    evidence = "\n".join(f"{c}: {s[-1]}" for c,s in cards.items()) or "(none)"
    return f"""I: {api}
Evidence from earlier code (D doc, A example, C caller, R related function). Ignore irrelevant or weak evidence.
{evidence}
Write a general property P and a metamorphic relation M. Try to catch silent errors on valid inputs. Use ? to abstain if insufficient evidence.
For P, x is the input, a is the observed return. For M, x is the base, y is the transformed input, a=f(x), b=f(y). Choose one transformation:
T1: {transforms[0]}.
T2: {transforms[1]}.
Expressions must be Boolean Python, using only these variables, literals, arithmetic, comparisons, and/or/not, indexing, slices, len, abs, int, float, str, round, min, max, type, isinstance, bool, or string methods startswith, endswith, split, strip, replace, find, index, count. No calls to f. Cite one source letter per line (I for interface alone).
Output exactly:
P source expression
M source T1_or_T2 expression
Use P ? or M ? when abstaining. No explanations. Replace the placeholders with actual letters and expressions."""

def model_dir(key):
    model,rev = read("models.json")[key]
    local = Path("models")/model.split("/")[-1]/rev
    default = Path.home()/".cache/huggingface/hub"/("models--"+model.replace("/","--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+key,local if local.exists() else default))

def run(key,out):
    lock = check("protocol.lock.json")
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
    from tokenizers import Tokenizer
    path = model_dir(key)
    torch.manual_seed(64017)
    start = perf_counter()
    codec = AutoTokenizer.from_pretrained(path,local_files_only=True)
    native = Tokenizer.from_file(str(path/"tokenizer.json"))
    net = AutoModelForCausalLM.from_pretrained(path,local_files_only=True,dtype=torch.bfloat16,
        device_map={"":"cuda:0"},attn_implementation="sdpa",quantization_config=BitsAndBytesConfig(
            load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    load_s = perf_counter()-start
    pad = codec.pad_token_id if codec.pad_token_id is not None else codec.eos_token_id
    data = dict(model=key, protocol=lock, load_s=load_s, device=torch.cuda.get_device_name(), cuda=torch.version.cuda,
        versions={p:importlib.metadata.version(p) for p in ("torch","transformers","tokenizers","bitsandbytes","accelerate")},
        python=sys.version, batches=[], rows=[])
    for view in VIEWS:
        for j in range(0,len(CASES),BATCH):
            keys = list(CASES)[j:j+BATCH]
            start = perf_counter()
            seqs = []
            for k in keys:
                inp = codec.apply_chat_template([dict(role="system",content=SYSTEM),
                    dict(role="user",content=prompt(k,view))],tokenize=False,add_generation_prompt=True)
                seq = native.encode(inp,add_special_tokens=False).ids
                if len(seq)>1100 or native.decode(seq,skip_special_tokens=False)!=inp:
                    raise ValueError("Prompt overflow or token loss")
                seqs.append(seq)
            w = max(map(len,seqs))
            ids = torch.tensor([[pad]*(w-len(s))+s for s in seqs],device="cuda")
            mask = torch.tensor([[0]*(w-len(s))+[1]*len(s) for s in seqs],device="cuda")
            with torch.inference_mode():
                generated = net.generate(input_ids=ids, attention_mask=mask, max_new_tokens=LIMIT,
                    do_sample=False, num_beams=1, use_cache=True,pad_token_id=pad,
                    temperature=None,top_p=None,top_k=None)
            torch.cuda.synchronize()
            elapsed = perf_counter()-start
            size = len(data["batches"])
            data["batches"].append(dict(view=view,seconds=elapsed,padded_in=w*len(keys),
                padded_out=(generated.shape[1]-w)*len(keys)))
            for k,seq,tokens in zip(keys,seqs,generated[:,w:].tolist(),strict=True):
                eos = net.generation_config.eos_token_id
                stop = eos if isinstance(eos,list) else [eos]
                end = next((i+1 for i,x in enumerate(tokens) if x in stop),len(tokens))
                data["rows"].append(dict(case=k,view=view,batch=size,prompt=digest(prompt(k,view)),
                    input_ids=digest(seq),tokens_in=len(seq),tokens_out=end,
                    text=native.decode(tokens[:end],skip_special_tokens=True)))
            print(key,view,j,round(elapsed,2),flush=True)
    data["peak_memory_bytes"] = torch.cuda.max_memory_allocated()
    write(Path(out)/(key+".json"),data)

if __name__=="__main__":
    p = argparse.ArgumentParser()
    p.add_argument("key",choices=read("models.json"))
    p.add_argument("--out",default="rerun")
    args=p.parse_args()
    run(args.key,args.out)
