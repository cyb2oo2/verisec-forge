"""Standalone tokenizer boundary lint and offline inspection of frozen candidate paths."""
import argparse
from score import *


def lint(file, prefix, separators, labels):
    # A tokenizer JSON is sufficient. No checkpoint, user code or inference is needed.
    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(str(file))
    ids = lambda s: tok.encode(s, add_special_tokens=False).ids
    text = lambda v: tok.decode(v, skip_special_tokens=False)
    require(len(labels)==len(set(labels)) and len(labels)>=2 and all(labels), "provide distinct, nonempty labels")
    rows = []
    for sep in separators:
        for label in labels:
            shown = prefix+sep+label
            canonical = ids(shown)
            forced = ids(prefix)+ids(sep)+ids(label)
            rows.append(dict(surface=shown,separator=sep,label=label,canonical=canonical,split=forced,
                identical_ids=canonical==forced,lossless=text(canonical)==text(forced)==shown,
                preserves_prefix=canonical[:len(ids(prefix))]==ids(prefix)))
    return dict(tokenizer_sha256=sha(file.read_bytes()),rows=rows,
                changed=sum(not r["identical_ids"] for r in rows),
                non_roundtrip=sum(not r["lossless"] for r in rows),
                interpretation="A different ID path is a risk flag. A model run is needed to measure a decision change.")


def paths(raw, k, mapping, key):
    j = MAPS.index(mapping)
    a = raw["alphabet"]
    row = raw["rows"][k][j][key]
    candidates = []
    base = a["prefix"]
    for i,c in enumerate(mapping):
        label = NAMES[i]
        v = dict(answer="37"+SEPS[key]+c,meaning=label,
                 split=base+[a["codes"][SEPS[key]],a["codes"][c]],
                 native=base+a["joined"][key][c],split_logp=row[0]+row[1][i],
                 native_logp=(row[2][i] if len(row)==3 else row[0]+row[1][i]))
        candidates.append(v)
    result = dict(candidates=candidates)
    for v in (False, True):
        pick,tied,prob = choice(row,a,j,key,v)
        result["native" if v else "split"] = dict(answer=pick,tied=tied,probability=dict(zip(LETTERS,prob)))
    return result


def inspect(model, key, mapping, sep):
    check("protocol")
    check("forecasts")
    qs, gold = questions()
    raw = read("raw/"+model+".json")
    q = next((v for v in qs if v["id"]==key),None)
    require(q,"use --list for IDs")
    x = paths(raw,key,mapping,sep)
    x.update(task=q,expected=gold[key],natural_mnemonic=raw["free"][key][0],mapping=mapping,
             model=model,separator=sep,logp_reference="conditional on 37, excludes any stop symbol")
    if q["task"]=="go" and q["unit"]!="hidden":
        p = read("frame.json")["candidates"][q["unit"]]
        x.update(source=p,actual=read("returns.json")[q["unit"]][q["panel"]])
    return x


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    a = parser.add_mutually_exclusive_group(required=True)
    a.add_argument("--tokenizer",type=Path,help="local tokenizer.json")
    a.add_argument("--id",help="frozen judgment ID")
    a.add_argument("--list",action="store_true")
    parser.add_argument("--prefix",default="37")
    parser.add_argument("--separators",nargs="+",default=list(SEPS.values()))
    parser.add_argument("--labels",nargs="+",default=list(LETTERS))
    parser.add_argument("--model",choices=MODELS,default="Q7")
    parser.add_argument("--mapping",choices=MAPS,default=LETTERS)
    parser.add_argument("--sep",choices=SEPS,default="slash")
    args = parser.parse_args()
    if args.list:
        qs,truth = questions()
        for q in qs:
            print(q["id"],q["task"],q["group"],truth[q["id"]])
    else:
        data = (lint(args.tokenizer,args.prefix,args.separators,args.labels) if args.tokenizer
                else inspect(args.model,args.id,args.mapping,args.sep))
        print(json.dumps(data,ensure_ascii=False,indent=2))
