# Reproduce the four-call search

All paths below assume the repository root. A sparse checkout that includes all of `verisec` is enough. The standard-library checks were exercised under CPython 3.11 and 3.13. No network, compiler, accelerator or credentials are needed to rescore the committed records.

```sh
python -B -S verisec/seek/verify.py
python -B -S verisec/seek/diagnose.py --check
python -B -S verisec/seek/publish.py --check
python -B -S verisec/seek/witness.py --case jpoirier/algorithms
python -B -S verisec/seek/witness.py --case jpoirier/algorithms --donor linehk/go-algorithms
python -B -S verisec/seek/witness.py --case nimrodshn/algorithms --arm boundary --budget 2
```

Open [explore.html](explore.html) locally. Its buttons query the committed returns. Gray slots are ignored. The minimum witness is chosen by the auditor only. For your own integer lists supply a JSON file such as `{"x":[1,0,2],"observed":[1,0,0]}` to `witness.py --file my.json`. The checker accepts only the stated input domain, returns zero-based descending pairs and signed count differences, and does not run user programs.

## Custody and checks

- [Plan](https://github.com/cyb2oo2/verisec-forge/commit/207975a), [sampling and oracle](https://github.com/cyb2oo2/verisec-forge/commit/4ba8f07), [roster](https://github.com/cyb2oo2/verisec-forge/commit/7f8ccbf) and [method](https://github.com/cyb2oo2/verisec-forge/commit/9904588) precede the predictions in Git. These were local history before the first upload.
- [Public forecast commit](https://github.com/cyb2oo2/verisec-forge/commit/3d5c2386d9ab85f008eac8e6275b343bc9409df7) and [Actions record](https://github.com/cyb2oo2/verisec-forge/actions/runs/52591277531) precede the snapshot replay. Use `--sealed-only` with the verifier at that revision. The seal covers historical decisions too, but those targets were already executed to construct the sample.
- [Scores and audit plan](https://github.com/cyb2oo2/verisec-forge/commit/22de77e) follow execution. The donor analysis, authors' tests, restored package state and readout comparisons are secondary. The baseline implementation and predictions have separate locks. The release lock covers computed evidence and the frozen offline tools. The narrative reports are outside it.
- [frame.json](frame.json) has the original paths, source hashes and parents. [screen.json](screen.json) retains the search tips and filtering ledger. Historical screening and its project choices are retrospective. Live reruns of `collect.py` would sample different tips. Use the pinned restoration below for verifiable evaluation. No third-party Go sources, model weights, private cache or executables are included.

## Rebuild prompts and executable evidence

Install Git and Go, then use a clean environment. Tested on Windows with CPython 3.13.14, Git, requests 2.33.1, tree-sitter 0.25.2, tree-sitter-go 0.25.0, and Go 1.25.5. Set `SEEK_GO` to the absolute path of a Go binary in its installation's bin directory if it is not on PATH. Restoration needs public GitHub access. Bare repositories and intermediate files stay in a fresh scratch directory. The first two commands after installation do not execute upstream programs.

```sh
python -m pip install requests==2.33.1 tree-sitter==0.25.2 tree-sitter-go==0.25.0
python -B verisec/seek/restore.py outputs/seek-check
python -B -S verisec/seek/verify.py --packet outputs/seek-check
python -B verisec/seek/evaluate.py outputs/seek-check --check
python -B verisec/seek/appendix.py outputs/seek-check --check
```

Restore fetches pinned objects at depth two, checks first parents and change messages, reconstructs normalized Go function closures and checks their hashes. The packet option additionally rehashes every prompt and recomputes all baseline choices. The two execution commands compile and run reviewed declarations locally. Use a disposable environment without credentials for native replay. The guards in this study are scoped to these specific functions, not a general sandbox. The appendix separately runs individual upstream tests for the three explicit fixes, plus the diagnostic for the omitted package storage. No full upstream suites are claimed. Clocks are recorded once and excluded from equality comparisons.

## Model replay

Use the exact snapshot directories in [models.json](../models.json), either in the local Hugging Face cache, `models/<short-name>/<revision>` or paths `VERISEC_Q7`, `VERISEC_Q1`, `VERISEC_DS`. Connect a suitable NVIDIA accelerator. The original runs used PyTorch 2.11.0+cu130, CUDA 13.0, transformers 5.4.0, bitsandbytes 0.50.0, tokenizers 0.22.2, accelerate 1.13.0, NF4 and BF16. Greedy runs are sensitive to kernels, padding and quantization. Model files are opened locally. New output directories below are relative to `verisec/seek`. Never replace the published logs.

```sh
python -B verisec/seek/infer.py Q7 outputs/seek-check rerun
python -B verisec/seek/infer.py Q1 outputs/seek-check rerun
python -B verisec/seek/infer.py DS outputs/seek-check rerun
python -B verisec/seek/readout.py Q7 outputs/seek-check paired-rerun
python -B verisec/seek/readout.py Q1 outputs/seek-check paired-rerun
python -B verisec/seek/readout.py DS outputs/seek-check paired-rerun
```

`readout.py` always conditions on the published proposals. To score an independent generation without changing any locks run this from `verisec/seek` using a Python interpreter.

```python
from score import MODELS, read, score
for m in MODELS:
    result = score(read("frame.json"), read("returns.json"), read(f"rerun/{m}.json"))
    print(m, result["groups"]["history"]["arms"]["code"])
```

## Later evidence

Take a new observation with `python -B verisec/seek/followup.py --output outputs/seek-followup-02.json`. It reads default Git refs only and refuses to overwrite files. A changed tip requires inspection of ancestry, intent, target, old and new tests and behavior. An unchanged tip remains censored. Unavailable data have no implicit label. No background observation is scheduled.
