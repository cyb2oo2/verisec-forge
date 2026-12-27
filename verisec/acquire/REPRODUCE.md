# Reproduce the acquisition study

Run commands at the repository root. The project is verisec. The existing GitHub slug is retained.

## Offline audit

```sh
python -B -S verisec/acquire/verify.py
python -B -S verisec/acquire/publish.py --check
python -B -S verisec/acquire/receipt.py verisec/acquire/example.json
```

CPython 3.11 or 3.13, standard library only. No downloads, no local checkpoints and no GPU. The first command checks the three local locks, known name collisions, intervention structure, counterfactual controls, scores from raw cyclic choices, all paired tests, timing and token ledgers, and an independent exact-claim checker on all panels. It reconstructs menu IDs without needing upstream code. A second parser reads the visible requirements directly from the rendered reader questions. The second command checks the appendix and offline explorer byte-for-byte. Open [explore.html](explore.html) locally to inspect any deployment. These commands do not independently rerun model inference or verify the content of unavailable upstream archives.

The [receipt tool](CHECKER.md) is usable without this benchmark. Test malformed, unknown, inactive and conflicting cases with `python -m pytest -q tests/test_verisec_acquire.py` in a development environment.

## Independent source replay

Use a separate working directory for downloaded files. The original environment used CPython 3.13.14 with requests 2.33.1.

```sh
python -B verisec/acquire/witness.py outputs/acquire-replay --fetch
python -B -S verisec/acquire/witness.py outputs/acquire-replay
```

Fetch one pinned archive per distribution into memory and read two named members, which may be the same file. Check archive and file digests from [projects.json](projects.json). Parse all witness literals before running the reviewed definitions. No installation of these distributions is needed. This step executes selected upstream code and is not a sandbox. Use only the reviewed manifest in a suitable local environment. A few older docstrings can raise benign Python escape-sequence warnings. Times vary and are not used for checking equality.

## Prompt and GPU replay

Use the pinned revisions in [models.json](../models.json). Supply local snapshot directories via `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS` or the indicated local caches. The original run used an RTX 4070 Ti, torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, accelerate 1.13.0 and bitsandbytes 0.50.0. The following commands require these dependencies and the source replay above.

```sh
python -B verisec/acquire/tokens.py outputs/acquire-replay
python -B verisec/acquire/infer.py Q7 outputs/acquire-replay --out rerun
python -B verisec/acquire/infer.py Q1 outputs/acquire-replay --out rerun
python -B verisec/acquire/infer.py DS outputs/acquire-replay --out rerun
```

The tokenizer step checks the exact complete prompt digest, all native token IDs by digest and per-prompt lengths. All inference runs are local and refuse to overwrite an existing completed file. Use `--preflight` for tokenization alone. Output paths are relative to `verisec/acquire`. GPU logits and timings may change with hardware, package versions and quantization. To score a new run separately, execute this snippet inside `verisec/acquire` after producing the three new logs. It does not modify the published files.

```python
from common import read
from game import split
from score import MODELS, analyze, decode

for name in MODELS:
    pred, ties = decode(read("rerun/" + name + ".json"))
    groups = split()
    groups["all"] = groups["main"] + groups["confirmation"]
    for group, keys in groups.items():
        result = analyze(pred, keys, group)
        print(name, group, result["primary"], result["metrics"]["main/model"])
```

## Extra analyses

The shared-budget results are in [budget.json](budget.json). The hard two-query limit remains the primary analysis. The separate [binary readout probe](READOUT.md) was designed after seeing those primary results. Run `python -B -S verisec/acquire/probe.py verify` to audit it. To rerun these supplementary models use a scratch copy of the directory without its `probe/` log subdirectory, then invoke `python -B verisec/acquire/probe.py Q7` and likewise for Q1 and DS. That path uses only frozen call records and local model snapshots. Never overwrite the canonical logs or their locks.

## Provenance

[Sampling plan](PLAN.md) → [screening](SAMPLING.md) → [fixed endpoints](ENDPOINTS.md) → [protocol digest](protocol.lock.json) → [supplementary checks](EXTRA.md) → [raw records](runs.lock.json) → [counts](results.json). The raw logs retain every candidate score by letter, an ID digest per rendered menu, and batch metadata. Each distinct counterfactual is evaluated once per placement per model. Input tokens include the full chat template and all letter rotations. No decoding retries. The Git history records the local ordering, without external preregistration. Third-party releases and model weights remain with their respective publishers.
