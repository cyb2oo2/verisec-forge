"""Reconstruct the upstream files outside the checkout. No whole-package imports."""
from pathlib import Path
import hashlib
import re
import argparse
from evidence import source, prompts, CASES
from common import check, read, sha, save, require, ROOT


def blob(b):
    return hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()


def apply(before, diff):
    oldid, newid = re.search(r"(?m)^index ([0-9a-f]+)\.\.([0-9a-f]+)", diff).groups()
    require(blob(before).startswith(oldid), "base blob")
    lines = before.decode().splitlines(True)
    hunks = list(re.finditer(r"(?m)^@@ -(\d+),?(\d*) \+\d+,?\d* @@[^\n]*\n", diff))
    for i in reversed(range(len(hunks))):
        h = hunks[i]
        end = hunks[i+1].start() if i+1 < len(hunks) else len(diff)
        block = diff[h.end():end].splitlines(True)
        old, new = [], []
        prev = ""
        for row in block:
            if row.startswith("\\ No newline"):
                for group, signs in ((old, "- "), (new, "+ ")):
                    if prev in signs and group:
                        group[-1] = group[-1].rstrip("\r\n")
            else:
                prev = row[0]
                if prev in " -":
                    old.append(row[1:])
                if prev in " +":
                    new.append(row[1:])
        pos = int(h[1])-1
        require(lines[pos:pos+len(old)] == old, "wrong context")
        lines[pos:pos+len(old)] = new
    after = "".join(lines).encode()
    require(blob(after).startswith(newid), "fixed blob")
    return after


def records(shards, fetch=False):
    import pyarrow.parquet as pq
    check("blind.lock.json")
    pool = read("pool.json")
    byid = {}
    for name, digest in pool["shards"].items():
        path = shards / name
        if fetch and not path.exists():
            import requests
            url = f"https://huggingface.co/datasets/{pool['dataset']}/resolve/{pool['revision']}/data/{name}"
            response = requests.get(url, timeout=160)
            response.raise_for_status()
            require(sha(response.content) == digest, "dataset")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(response.content)
        require(sha(path.read_bytes()) == digest, name)
        wanted = {p["row"] for p in CASES.values() if p["source"] == name}
        pos = 0
        for batch in pq.ParquetFile(path).iter_batches(batch_size=128, columns=[
                "repo","base_commit","instance_id","patch","test_patch","FAIL_TO_PASS","problem_statement"]):
            for j in wanted:
                if pos < j <= pos+batch.num_rows:
                    byid[name, j] = batch.slice(j-pos-1,1).to_pylist()[0]
            pos += batch.num_rows
    out = {}
    for k, p in CASES.items():
        r = byid[p["source"], p["row"]]
        require((r["repo"], r["base_commit"], r["instance_id"]) == (p["repo"], p["base"], p["id"]), k)
        out[k] = r
    return out

def reconstruct(cache, shards, fetch=False, record=False):
    rows = records(shards, fetch)
    members = prompts(cache / "base", fetch)
    require({k:sha(v) for k,v in members.items()} == read("prompts.json"), "prompt drift")
    manifest = {}
    for k, p in CASES.items():
        r = rows[k]
        base = source(cache / "base", p, p["path"])
        diff, = [b for b in r["patch"].split("diff --git ")[1:] if b.startswith("a/"+p["path"]+" ")]
        after = apply(base, diff)
        manifest[k] = dict(before=sha(base), after=sha(after), patch=sha(r["patch"]),
                           tests=sha(r["test_patch"]), fail_to_pass=sha(r["FAIL_TO_PASS"]),
                           problem=sha(r["problem_statement"]))
        for version, data in (("old", base), ("new", after)):
            path = cache / "pairs" / k / version
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
    if record:
        require(not (ROOT / "revisions.json").exists(), "refuse overwrite")
        save("revisions.json", manifest)
    else:
        require(sha(manifest) == sha(read("revisions.json")), "revision drift")
    print("Verified both Git blobs and both shards for", len(rows), "projects")
    return rows


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("cache", type=Path)
    p.add_argument("shards", type=Path)
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--record", action="store_true")
    a = p.parse_args()
    reconstruct(a.cache, a.shards, a.fetch, a.record)
