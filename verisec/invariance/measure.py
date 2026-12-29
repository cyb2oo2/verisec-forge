"""One model run on a hashed packet of chat prompts, with no label access in the inference loop."""
import os
import importlib.metadata
from time import perf_counter
from tasks import MAPS, SEPS, SYSTEM
from common import *


def location(model):
    name, rev = read("../models.json")[model]
    local = Path("models") / name.split("/")[-1] / rev
    hub = Path.home()/".cache/huggingface/hub"/("models--"+name.replace("/", "--"))/"snapshots"/rev
    return Path(os.environ.get("VERISEC_"+model, local if local.exists() else hub))


def codec(model):
    from transformers import AutoTokenizer
    from tokenizers import Tokenizer
    src = location(model)
    chat = AutoTokenizer.from_pretrained(src, local_files_only=True)
    tok = Tokenizer.from_file(str(src/"tokenizer.json"))
    ids = lambda s: tok.encode(s, add_special_tokens=False).ids
    symbols = {s:ids(s) for s in "YN?ABC/# "}
    require(all(len(x)==1 for x in symbols.values()), "single symbols")
    codes = {s:x[0] for s,x in symbols.items()}
    joined = {}
    for key,sep in SEPS.items():
        joined[key] = {}
        for letter in "YN?ABC":
            suffix = sep+letter
            z = ids(suffix)
            split = [codes[sep],codes[letter]]
            require(z==split or len(z)==1, "uncontrolled segmentation")
            require(ids("37"+suffix)==ids("37")+z, "boundary")
            for spelling in (split,z):
                require(tok.decode(ids("37")+spelling,skip_special_tokens=False)=="37"+suffix, "same visible answer")
            joined[key][letter] = z
    def tokenize(s):
        text = chat.apply_chat_template([dict(role="system",content=SYSTEM), dict(role="user",content=s)],
                                       tokenize=False, add_generation_prompt=True)
        t = ids(text)
        require(t+ids("37")==ids(text+"37") and tok.decode(t,skip_special_tokens=False)==text, "chat boundary")
        require(len(t)<960, "prompt limit")
        return t
    return chat, tok, tokenize, dict(codes=codes, joined=joined, prefix=ids("37"))


def token_data(model, d):
    prompts = read(d.resolve()/"prompts.json")
    require(sha(prompts)==read("packet.lock.json")["prompts"], "prompt digest")
    chat,tok,tokenize,alphabet = codec(model)
    seqs = {(k,j):tokenize(s) for k,rows in prompts.items() for j,s in enumerate(rows)}
    records = {k:[[len(seqs[k,j]),sha(seqs[k,j])] for j in range(len(MAPS))] for k in prompts}
    return chat, tok, seqs, alphabet, records


def groups(seqs, free=False):
    pending = []
    lanes = 1 if free else 3
    for z in sorted(seqs,key=lambda z:(len(seqs[z]),sha(z))):
        if free and z[1]!=0:
            continue
        if pending and ((len(pending)+1)*lanes*(len(seqs[z])+3)>3200 or len(pending)*lanes>=12):
            yield pending
            pending = []
        pending.append(z)
    if pending:
        yield pending


def run(model, d, folder):
    path = ROOT/folder/(model+".json")
    require(model in MODELS and not path.exists(), "model or overwrite")
    start = perf_counter()
    commitment = check("protocol")
    import torch
    from transformers import AutoModelForCausalLM, BitsAndBytesConfig
    chat, tok, seqs, alphabet, records = token_data(model, d)
    codes = alphabet["codes"]
    torch.manual_seed(501183)
    net = AutoModelForCausalLM.from_pretrained(location(model),dtype=torch.bfloat16,attn_implementation="sdpa",
        device_map={"":"cuda:0"},local_files_only=True,quantization_config=BitsAndBytesConfig(
        load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_compute_dtype=torch.bfloat16)
        ).eval().requires_grad_(False)
    torch.cuda.synchronize()
    pad = chat.pad_token_id if chat.pad_token_id is not None else chat.eos_token_id
    eos = net.generation_config.eos_token_id
    stop = eos if isinstance(eos, list) else [eos]
    out = dict(model=model,protocol=commitment,device=torch.cuda.get_device_name(),cuda=torch.version.cuda,
               python=sys.version.split()[0],versions={v:importlib.metadata.version(v) for v in
               ("torch","transformers","tokenizers","accelerate","bitsandbytes")},alphabet=alphabet,
               inputs=records, rows={k:[None]*len(MAPS) for k in records}, free={},batches=[],
               load=perf_counter()-start)

    def tensors(rows):
        w = max(map(len,rows))
        ids = torch.tensor([[pad]*(w-len(z))+z for z in rows],device="cuda")
        att = torch.tensor([[0]*(w-len(z))+[1]*len(z) for z in rows],device="cuda")
        return ids,att,w

    with torch.inference_mode():
        for i,keys in enumerate(groups(seqs)):
            t = perf_counter()
            rows = [seqs[key]+alphabet["prefix"]+[codes[sep]] for key in keys for sep in SEPS.values()]
            ids,att,w = tensors(rows)
            logits = net(input_ids=ids,attention_mask=att,position_ids=(att.cumsum(-1)-1).clamp_min(0),
                         use_cache=False,logits_to_keep=2).logits
            # One forward pass obtains log P(separator), log P(letter|separator) and, for
            # merged tokens, log P(separator+letter). The common prefix is fixed.
            idx = []
            for k,j in keys:
                for a,sep in SEPS.items():
                    base = [codes[sep]]+[alphabet["joined"][a][v][0] for v in MAPS[j]]
                    idx.append([base, [codes[v] for v in MAPS[j]]+[codes[sep]]])
            picked = logits.float().log_softmax(-1).gather(2,torch.tensor(idx,device="cuda")).tolist()
            for h,(k,j) in enumerate(keys):
                item = {}
                for n,a in enumerate(SEPS):
                    left,right = picked[h*3+n]
                    row = [left[0],right[:3]]
                    if len(alphabet["joined"][a]["Y"])==1:
                        row.append(left[1:])
                    item[a] = row
                out["rows"][k][j] = item
            out["batches"].append(["forced",len(rows),w,perf_counter()-t])
            if i%80==0:
                print(model,"paired",i,round(perf_counter()-start,1),flush=True)
        for i,keys in enumerate(groups(seqs,True)):
            t = perf_counter()
            rows = [seqs[key] for key in keys]
            ids,att,w = tensors(rows)
            seq = net.generate(input_ids=ids,attention_mask=att,max_new_tokens=12,do_sample=False,num_beams=1,
                               use_cache=True,pad_token_id=pad,temperature=None,top_p=None,top_k=None)
            for (k,j), new in zip(keys,seq[:,w:].tolist()):
                n = next((p+1 for p,x in enumerate(new) if x in stop),len(new))
                out["free"][k] = [tok.decode(new[:n], skip_special_tokens=True), n]
            out["batches"].append(["free",len(rows),w,perf_counter()-t])
        torch.cuda.synchronize()
    out.update(wall=perf_counter()-start,peak=torch.cuda.max_memory_allocated())
    save(path,out,True)
    print(model,"finished",len(seqs),round(out["wall"],1),flush=True)


if __name__=="__main__":
    model, d = sys.argv[1], Path(sys.argv[2])
    if "--tokens" in sys.argv:
        _,_,seqs,alphabet,records = token_data(model,d)
        print(model, "tokens", len(seqs), max(map(len,seqs.values())), sha(records), sha(alphabet))
        if "--check" in sys.argv:
            saved = read("raw/"+model+".json")
            require(alphabet==saved["alphabet"] and records==saved["inputs"], "token replay")
    else:
        run(model,d,Path(sys.argv[3]) if len(sys.argv)>3 else Path("raw"))
