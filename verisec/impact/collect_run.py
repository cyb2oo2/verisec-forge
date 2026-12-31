"""Main inference. Only opaque keys and unlabeled user packets are used."""
import sys
from pathlib import Path
from reader import *


def main(m,d,dest):
    start=perf_counter()
    pin=check("protocol")
    style=chosen(m)
    res=resources(m)
    calls=read(d/"packet.json")
    require(sha(calls)==read("manifest.json")["packet"],"packet")
    ids={k:prepare(m,res,*v,style)for k,v in calls.items()}
    sig=read("tokens/"+m+".json")
    require(sig["inputs"]==sha(ids) and sig["style"]==style,"tokenization")
    run(m,res,ids,dest/(m+".json"),pin,start)


if __name__=="__main__":
    main(sys.argv[1],Path(sys.argv[2]).resolve(),Path(sys.argv[3]).resolve()if len(sys.argv)>3 else HOME/"raw")
