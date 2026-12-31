"""Execute selected declarations only in an isolated interpreter with a step budget."""
from pathlib import Path
import sys
if sys.flags.isolated:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from packet import *
from screen import qualify,bounded
from worker import load_function


def verify(units,panel):
    count=0
    for s in panel["selected"]:
        k=s["unit"]
        u=units[k]
        m=panel["roster"][k]
        require(sha(u["plain"])==m["canonical"] and sha(u["code"])==m["view"],"body")
        require(qualify(u)==("eligible",m["family"]),"spec")
        for b in s["blocks"]:
            for i,mask,order in variants(b):
                code=program(u["code"],b,mask,order)
                edits=[n for n in ast.walk(ast.parse(code))if isinstance(n,ast.Name) and n.id=="aux"]
                require(len(edits)==int(mask!="base") and all(isinstance(n.ctx,ast.Store) for n in edits),"unused")
                f=load_function(code)[0]
                x=b["inputs"][i]
                v=bounded(lambda:f(list(x)))
                require(type(v)==int and v==b["answers"][i]==reference(m["family"],x),"intervention")
                count+=1
    print(2*len(units)*4096,"finite-domain calls and",count,"displayed executions verified.")


if __name__=="__main__":
    d=Path(sys.argv[1]).resolve()
    verify(read(d/"selected.json"),read("panel.json"))
