"""Record a dated snapshot of HEAD references only. Never calls a changed program."""
from archive import git,ThreadPoolExecutor
from utils import *
from datetime import datetime,timezone
import argparse

SEAL="3d5c2386d9ab85f008eac8e6275b343bc9409df7"
START="2026-12-29T18:58:29Z"

def state(b,head):
    if head is None:return "unavailable"
    return "censored" if b==head else "new tip, manual review pending"

def current():
    return {k:p for k,p in read("frame.json").items() if p["role"]=="current"}

def record(pair):
    k,p=pair
    repo=p["repo"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+",repo),"repository")
    head=None
    for _ in range(2):
        try:
            raw=git("ls-remote","--exit-code","https://github.com/"+repo+".git","HEAD",timeout=40)
            text=raw.decode().strip()
            require(re.fullmatch("[0-9a-f]{40}\tHEAD",text),"remote")
            head=text.split()[0]
            break
        except Exception:pass
    return k,dict(repo=repo,baseline=p["b"],observed=head,state=state(p["b"],head),
                  utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

def validate(data):
    require(data["seal"]==SEAL and data["start"]==START,"seal")
    rows=data["records"]
    require(set(rows)==set(current()),"current owners")
    for k,p in current().items():
        q=rows[k]
        require(q["baseline"]==p["b"] and q["repo"]==p["repo"],"target")
        require(q["observed"] is None or re.fullmatch("[0-9a-f]{40}",q["observed"]),"commit")
        require(q["state"]==state(p["b"],q["observed"]),"censor")
        require(datetime.fromisoformat(q["utc"])>=datetime.fromisoformat(START),"time")

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--output",type=Path,required=True,help="New path for one observation")
    path=ap.parse_args().output
    check("forecasts")
    require(not path.exists(),"use a new observation path")
    with ThreadPoolExecutor(5) as pool:
        data=dict(seal=SEAL,start=START,records=dict(pool.map(record,current().items())))
    validate(data)
    path.parent.mkdir(exist_ok=True,parents=True)
    with path.open("xb") as f:f.write(json.dumps(data,ensure_ascii=False,indent=2).encode()+b"\n")
    for q in data["records"].values():print(q["repo"],q["utc"],q["state"])
