"""Optional independent token-stream check. No GPU inference or network requests."""
import argparse
from common import read,require,sha,check
from infer import prep,render,location
from domain import promptset
from pathlib import Path

if __name__=="__main__":
    from tokenizers import Tokenizer
    from transformers import AutoTokenizer
    cli=argparse.ArgumentParser()
    cli.add_argument("cache",type=Path)
    a=cli.parse_args()
    check("predictions.lock.json")
    check("domain_predictions.lock.json")
    main=render(a.cache)
    secondary=promptset()
    for model in read("../models.json"):
        p=location(model)
        codec=AutoTokenizer.from_pretrained(p,local_files_only=True)
        native=Tokenizer.from_file(str(p/"tokenizer.json"))
        for folder,data in [("raw",main),("domain_raw",secondary)]:
            log=read(f"{folder}/{model}.json")
            count=0
            for key,pair in data.items():
                seqs=prep(codec,native,pair)
                require(sha(seqs)==log["records"][key]["ids"],key)
                count+=len(seqs)
            print(model,folder,count,"rotations matched",flush=True)
