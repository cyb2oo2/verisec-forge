"""Locate direct literal test inputs. This module never returns expected values."""
import re
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from mine import FRAME, repo, run
from common import require,sha,save,encode
SIMPLE=r"""(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)"""
PAIR=rf"""['"]?\w+['"]?\s*:\s*{SIMPLE}"""
LIT=rf"""(?:{SIMPLE}|\[\s*(?:{SIMPLE}(?:\s*,\s*{SIMPLE})*)?\s*\]|\{{\s*(?:{PAIR}(?:\s*,\s*{PAIR})*)?\s*\}})"""
CALL=rf'(?P<name>[a-zA-Z_$][\w.$]*)\(\s*(?P<args>{LIT}(?:\s*,\s*{LIT})*)\s*\)'
TEST=re.compile(rf'\b(?:equal|deepEqual|deepStrictEqual|strictEqual|same|is|equals|eq|assertEquals|assertEqual)\s*\(\s*{CALL}\s*,\s*({LIT})\s*[,)]',re.I)
ALT=re.compile(rf'\b(?:expect|assert)\s*\(\s*{CALL}\s*(?:\)\.(?:to\.)?(?:be\.)?(?:deep\.)?(?:toBe|toEqual|eql|equal|be)\(|===?\s*)\s*({LIT})\s*[,)]',re.I)
DIRECT=re.compile(rf'\b(?:assert|true|false|ok)\s*\(\s*!?\s*{CALL}\s*\)',re.I)
BAD=re.compile(r'(?i)secur|denial|redos|overfl|vuln|malici|attac|pollut|crash|hang|exhaust|infinite|injection|exploit|prototype|unicode escape|slow|unsafe|performance|insecure|catastroph|dos\b')
def istest(p):
    return bool(re.search(r'(?i)(?:^|[/_.-])(?:test[s]?|spec[s]?|__tests__)(?:[/_.-]|$)',p))


def history(folder,r,tip):
    loc=repo(folder,r)
    log=run("-C",loc,"log","--no-merges","--max-count=900","--format=%x1e%H %P %s","--no-renames","--no-color",
            "--no-ext-diff","-U0","--patch",tip,"--","*.js","*.cjs","*.mjs","*.ts")
    result=[]
    for chunk in log.split(b"\x1e")[1:]:
        head,_,diff=chunk.decode("utf-8","replace").partition("\n")
        fields=head.split(" ",2)
        if len(fields)!=3 or len(fields[1])!=40 or BAD.search(fields[2]) or len(diff)>38000:
            continue
        sha1,base,title=fields
        patches={part.splitlines()[0].split(" b/")[-1]:part for part in diff.split("diff --git ")[1:]}
        code=[p for p in patches if not istest(p) and not re.search(r"(?i)(?:dist/|min\.js|bench|examples?|config|webpack|\.d\.ts|demo|rollup|docs/|build/|scripts/|fixtures/)",p)]
        if len(code)!=1 or not any(s.startswith("-") and not s.startswith("---") for s in patches[code[0]].splitlines()):
            continue
        tests=[p for p in patches if istest(p)]
        bug=bool(re.search(r"(?i)fix|correct|wrong|incorrect|bug|proper|respect|avoid|handle|should|rounding|allow|don't|do not|support negative",title))
        for p in sorted(tests):
            for line in patches[p].splitlines():
                if line[:1]!="+" or len(line)>290 or "=>" in line or "//" in line or "function" in line:
                    continue
                m=TEST.search(line) or ALT.search(line) or DIRECT.search(line)
                if not m or len(m["args"])>135 or len(m['name'])>45 or "http" in line or re.search(r"\b(?:exec|require|import|eval|constructor)\b", line):
                    continue
                result.append(dict(repo=r,base=base,change=sha1,unit=code[0],test=p,fn=m["name"],args=m["args"],
                    likely=bug,assertion=sha(line),patchlines=sum(l.startswith(("+","-")) for l in patches[code[0]].splitlines())-2))
                break
            if result and result[-1]["change"]==sha1:
                break
    return result


def inventory(folder,r):
    try:
        tip=run("-C",repo(folder,r),"rev-parse","HEAD").decode().strip()
        found=history(folder,r,tip)
        return dict(tip=tip,hits=found)
    except Exception as e:
        return dict(error=type(e).__name__)


if __name__=="__main__":
    folder=Path(sys.argv[1])
    with ThreadPoolExecutor(max_workers=4) as pool:
        keys=[r for r,v in FRAME.items() if v!="excluded"]
        index=dict(zip(keys,pool.map(lambda r:inventory(folder,r),keys)))
        (folder/"index.json").write_bytes(encode(index))
        print(sum(len(p.get("hits",[])) for p in index.values()),"literal test candidates")
