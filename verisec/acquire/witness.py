"""Read only literal upstream witnesses, then replay pre-reviewed pure function extracts."""
import argparse
import ast
import collections
from decimal import Decimal
import functools
import io
from operator import getitem
from pathlib import Path
import re
import tarfile
import time
import zipfile
from common import ROOT, read, save, require, sha


def obtain(cache, name, p):
    import requests
    url = p["artifact"]
    require(url.startswith("https://files.pythonhosted.org/packages/"), name)
    for attempt in range(4):
        try:
            response = requests.get(url, timeout=40)
            response.raise_for_status()
            break
        except requests.RequestException:
            if attempt == 3:
                raise
            time.sleep(2**attempt)
    blob = response.content
    require(sha(blob) == p["archive_sha256"], name)
    cache.mkdir(parents=True, exist_ok=True)
    for part in ("source", "witness"):
        stream = io.BytesIO(blob)
        member = p[part]["member"]
        if zipfile.is_zipfile(stream):
            with zipfile.ZipFile(stream) as z:
                data = z.read(member)
        else:
            stream.seek(0)
            with tarfile.open(fileobj=stream) as z:
                data = z.extractfile(member).read()
        require(sha(data) == p[part]["digest"], name)
        (cache / (name + "." + part)).write_bytes(data)


def literal(lines, line, target):
    text = lines[line - 1].strip()
    if text.startswith(">>> "):
        form = "doctest"
        call = ast.parse(text[4:], mode="eval").body
        expected = ast.literal_eval(lines[line].strip())
    else:
        node = ast.parse(text).body[0]
        if isinstance(node, ast.Assert):
            form = "assert"
            a = node.test.left
            b, = node.test.comparators
            require(len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq), line)
        else:
            form = "assertEqual"
            require(node.value.func.attr == form, line)
            a, b = node.value.args
        call, value = (a, b) if isinstance(a, ast.Call) else (b, a)
        expected = ast.literal_eval(value)
    require(isinstance(call, ast.Call) and ast.unparse(call.func).split(".")[-1] == target, line)
    args = [ast.literal_eval(x) for x in call.args]
    kwargs = {x.arg: ast.literal_eval(x.value) for x in call.keywords}
    require(type(expected) in (str, int, bool, float), line)
    call.func = ast.Name(id=target, ctx=ast.Load())
    return dict(form=form, call=ast.unparse(call), expected=expected), args, kwargs


def body(text, p):
    names = {p["target"], *p["helpers"]}
    found = {}
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = ast.unparse(node.targets[0])
        elif isinstance(node, ast.FunctionDef) and node.name in names:
            name = node.name
            require(not node.decorator_list, name)
            if ast.get_docstring(node):
                node.body = node.body[1:]
            node.returns = None
            for arg in ast.walk(node):
                if isinstance(arg, ast.arg):
                    arg.annotation = None
        else:
            continue
        if name in names:
            require(name not in found, name)
            found[name] = node
    require(names == set(found), (names, set(found)))
    return ast.unparse(ast.Module(list(found.values()), []))


def sources(cache, k, p, fetch=False):
    if fetch and not all((cache / (k + "." + part)).exists() for part in ("source", "witness")):
        obtain(cache, k, p)
    data = {}
    for part in ("witness", "source"):
        blob = (cache / (k + "." + part)).read_bytes()
        require(sha(blob) == p[part]["digest"], k)
        data[part] = blob.decode("utf-8-sig")
    return data


def measure(cache, fetch=False):
    materials = {}
    for k, p in read("projects.json").items():
        data = sources(cache, k, p, fetch)
        cases = [literal(data["witness"].splitlines(), line, p["target"]) for line in p["lines"]]
        require(len({v[0]["call"] for v in cases}) == len({sha(v[0]["expected"]) for v in cases}) == 2, k)
        materials[k] = (cases, body(data["source"], p))
    results = {}
    for k, (cases, code) in materials.items():
        p = read("projects.json")[k]
        # Only the reviewed functions and the explicitly enumerated local constants.
        scope = dict(re=re, collections=collections, Path=Path, functools=functools,
                     getitem=getitem, reduce=functools.reduce, Decimal=Decimal)
        exec(compile(code, "<reviewed:" + k + ">", "exec"), scope)
        target = scope[p["target"]]
        rows = []
        for item, args, kwargs in cases:
            start = time.perf_counter_ns()
            actual = target(*args, **kwargs)
            elapsed = time.perf_counter_ns() - start
            require(sha(actual) == sha(item["expected"]), (k, actual, item))
            rows.append(dict(item, actual=actual, ns=elapsed))
        results[k] = dict(body=sha(code), cases=rows)
    return results


def verify(cache, fetch=False):
    observed = measure(cache, fetch)
    recorded = read("observed.json")
    for k, v in observed.items():
        require(v["body"] == recorded[k]["body"], k)
        for i, case in enumerate(v["cases"]):
            case["ns"] = recorded[k]["cases"][i]["ns"]
    require(sha(observed) == sha(recorded), "observed trace")
    print("Verified 48 literal upstream expectations and 48 executions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("cache", type=Path)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    if args.record:
        require(not (ROOT / "observed.json").exists(), "refuse overwrite")
        save("observed.json", measure(args.cache, args.fetch))
    else:
        verify(args.cache, args.fetch)
