"""Rebuild small, patch-coupled helper files for four projects."""
from pathlib import Path
import argparse
from common import save, read, sha, require, ROOT
from evidence import CASES, url
from rebuild import records, apply

EXTRA = {"numbers-2-rus": "num2rus/converter.py", "cyrillic-transliteration": "cyrtranslit/mapping.py",
         "darker": "src/darker/multiline_strings.py", "ruterstop": "ruterstop/utils.py"}


def build(folder, rows, record=False):
    bound = {}
    for k, path in EXTRA.items():
        f = folder / "pairs" / k / "helper-old"
        if k == "darker":
            b = b""
        elif f.exists():
            b = f.read_bytes()
        else:
            import requests
            r = requests.get(url(CASES[k], path), timeout=40)
            r.raise_for_status()
            b = r.content
        diff, = [d for d in rows[k]["patch"].split("diff --git ")[1:] if d.startswith("a/"+path+" ")]
        if k == "darker":
            require("new file mode" in diff, k)
            from rebuild import blob
            diff = diff.replace("index 0000000..", "index "+blob(b)+"..", 1)
        new = apply(b, diff)
        bound[k] = dict(path=path, before=sha(b), after=sha(new))
        f.write_bytes(b)
        f.with_name("helper-new").write_bytes(new)
    if record:
        require(not (ROOT/"helpers.json").exists(), "refuse overwrite")
        save("helpers.json", bound)
    else:
        require(bound == read("helpers.json"), "helper drift")
    print("Validated", len(bound), "companion file pairs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("cache", type=Path)
    parser.add_argument("shards", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    build(args.cache, records(args.shards), args.record)
