"""Re-tokenize the frozen prompts to account for the actual path through the policy."""
import argparse
from pathlib import Path
from common import ROOT, check, require, sha, read, save
from infer import location, prep
from tasks import corpus


def compute(cache):
    from tokenizers import Tokenizer
    from transformers import AutoTokenizer
    check("protocol.lock.json")
    tasks = corpus(cache)
    require(sha(tasks) == read("render.json")["tasks"], "render")
    result = {}
    for model in read("../models.json"):
        path = location(model)
        codec = AutoTokenizer.from_pretrained(path, local_files_only=True)
        native = Tokenizer.from_file(str(path / "tokenizer.json"))
        ids = {k: prep(codec, native, v) for k, v in tasks.items()}
        result[model] = dict(digests=sha({k: sha(v) for k, v in ids.items()}),
                             counts={k: sum(map(len, v)) for k, v in ids.items()})
        print(model, len(ids), sum(result[model]["counts"].values()), flush=True)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("cache", type=Path)
    parser.add_argument("--record", action="store_true")
    a = parser.parse_args()
    result = compute(a.cache)
    if a.record:
        require(not (ROOT / "tokens.json").exists(), "refuse overwrite")
        save("tokens.json", result, compact=True)
    else:
        require(sha(result) == sha(read("tokens.json")), "token mismatch")
