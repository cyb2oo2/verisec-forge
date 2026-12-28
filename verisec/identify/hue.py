"""Check the registered hue intervention on both recorded revisions."""
from itertools import product
import subprocess
import sys

from common import ROOT, Path, json, encode, sha, read, require, save
from dependencies import sources
from replay import packet
from variants import grid

KEY = "color-convert"
COLORS = [list(c) for c in product((0,1,63,127,191,254,255), repeat=3) if len(set(c))>1]


def execute(folder):
    frames = packet(folder, KEY, sources(folder))
    require({s:sha(f) for s,f in frames.items()} == read("executions.json")[KEY]["inputs"], KEY)
    src = (ROOT/"runner.cjs").read_text(encoding="utf-8").split("async function main(){")[0]
    src += """
    (async()=>{
      await boot();
      const rows=item.grid.map(rgb=>{
        const hcg=original.rgb.hcg.raw(rgb);
        const normal=original.hcg.rgb.raw(hcg.slice());
        const changed=hcg.slice();
        if(changed[0]<0) changed[0]+=360;
        return {rgb,hcg,normal,intervention:original.hcg.rgb.raw(changed)};
      });
      process.stdout.write(JSON.stringify(rows));
    })();
    """
    out = {}
    for side, frame in frames.items():
        run = subprocess.run(["node","--permission","--no-warnings","--experimental-vm-modules","-e",src],
            input=encode(dict(frame,grid=COLORS)),stdout=-1,stderr=-1,timeout=12,check=True)
        out[side] = json.loads(run.stdout)
    return out


def summarize(rows):
    require([x["rgb"] for x in rows]==COLORS and len(COLORS)==336,"RGB domain")
    require(not any(c[0] in COLORS for c in grid(KEY)), "color overlap")
    def fails(x, field):
        return max(abs(a-b) for a,b in zip(x["rgb"],x[field],strict=True))>1e-8
    def select(test):
        return {i for i,x in enumerate(rows) if test(x)}
    predicted = {i for i,(r,g,b) in enumerate(COLORS) if r>b>g}
    neg = select(lambda x:x["hcg"][0]<0)
    bad = select(lambda x:fails(x,"normal"))
    left = select(lambda x:fails(x,"intervention"))
    return dict(n=len(rows), predicted=len(predicted), negative=len(neg), failures=len(bad),
                predicted_missed=len(predicted-bad), other_failures=len(bad-predicted),
                hue_mismatch=len(neg^predicted), recovered=len(bad-left), remaining=len(left),
                introduced=len(left-bad), unexpected_changes=len(select(lambda x:x["normal"]!=x["intervention"])-neg))


if __name__=="__main__":
    data=execute(Path(sys.argv[1]))
    if "--record" in sys.argv:
        require(not (ROOT/"hue.json").exists(),"no overwrite")
        save("hue.json",data,compact=True)
    require(sha(data)==sha(read("hue.json")),"hue replay")
    print({s:summarize(rows) for s,rows in data.items()})
