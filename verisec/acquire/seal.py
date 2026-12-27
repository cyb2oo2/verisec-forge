"""Materialize phase hashes without silently replacing a previous lock."""
from common import ROOT, sha, save, check, require
import sys

PHASES = {
    "protocol": ["PLAN.md", "SAMPLING.md", "ENDPOINTS.md", "common.py", "game.py", "tasks.py",
                 "projects.json", "observed.json", "screen.json", "witness.py", "render.json",
                 "infer.py", "score.py", "seal.py", "../models.json", "../excluded.json",
                 "../origins.json", "../contracts/projects.json"],
    "runs": ["protocol.lock.json", "raw/Q7.json", "raw/Q1.json", "raw/DS.json"],
}


def seal(name):
    path = name + ".lock.json"
    require(not (ROOT / path).exists(), "existing " + path)
    if name == "runs":
        digest = check("protocol.lock.json")
        from common import read
        for model in ("Q7", "Q1", "DS"):
            log = read(f"raw/{model}.json")
            require(log["protocol"] == digest and log["model"] == model and
                    len(log["records"]) == 2160, "incomplete " + model)
    save(path, dict(files={k: sha((ROOT / k).read_bytes()) for k in PHASES[name]}))
    print(name, check(path))


if __name__ == "__main__":
    seal(sys.argv[1])
