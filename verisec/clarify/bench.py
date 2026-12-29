"""Wall time for two-step policies on identical prebuilt matrices. Excludes generating forecasts."""
import platform
import sys
from time import perf_counter_ns
from statistics import median
from family import Panel,PROJECTS,TARGETS,path,OLD,CLOSED
from score import records
from utils import save,sha,read,require,ROOT


def run():
    data=records()
    result=dict(python=platform.python_version(),repeats=7,policies={})
    for mode in (CLOSED,OLD):
        spaces=[Panel(k,data).space(t,mode) for k in PROJECTS for t in TARGETS]
        for name in ("lex","shape","gain","plan"):
            times=[]
            ref=[path(s,name) for s in spaces]
            for i in range(7):
                start=perf_counter_ns()
                active=[path(s,name) for s in spaces]
                times.append(perf_counter_ns()-start)
                require(active==ref,"nondeterminism")
            result["policies"][mode+"/"+name]=dict(episodes=len(spaces),wall_ns=times,
                median_ms=median(times)/1e6,paths=sha(active))
    return result


if __name__=="__main__":
    out=run()
    if "--record" in sys.argv:
        require(not (ROOT/"cpu.json").exists(),"no overwrite")
        save("cpu.json",out)
    for k,v in out["policies"].items():
        require(v["paths"]==read("cpu.json")["policies"][k]["paths"],k)
        print(k,v["median_ms"])
