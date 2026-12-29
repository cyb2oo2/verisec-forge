# Reproducing the invariance study

All paths assume the repository root. A sparse checkout of the full `verisec` directory is sufficient. Committed evidence includes model inputs as hashes, complete per-path candidate scores, raw free outputs, the assignment ledger and finite Go returns. Upstream code, model files, scratch repositories and binaries remain outside the release. See the [original authors and pins](CASES.md).

## Standard-library verification

Use CPython 3.11 or 3.13. No GitHub access or third-party packages are needed for these commands. They verify the design, compute both token paths, check identical-token controls, repeat the owner reassignment analysis and rebuild the interactive artifact.

```sh
python -B -S verisec/invariance/verify.py
python -B -S verisec/invariance/publish.py --check
python -B -S verisec/invariance/recheck.py --check
python -B -S verisec/invariance/inspect_readout.py --id 018e6ebe4cad7e --model Q7 --sep slash
python -B -S verisec/invariance/inspect_readout.py --list
```

Open [explore.html](explore.html) locally. The UI compares model, task, separator and label mapping. It can also exchange the body or remove it while keeping the target call and claim fixed. The original repository links are optional. The page performs calculations locally with the saved scores.

The inspection tool can also check an unrelated local tokenizer without loading a model. Install `tokenizers` and supply a path to a tokenizer JSON. Changed IDs alone cannot predict whether a semantic decision will change.

```sh
python verisec/invariance/inspect_readout.py --tokenizer path/to/tokenizer.json --prefix 37 --labels Y N "?"
```

## Order of commitments

[Initial plan](https://github.com/cyb2oo2/verisec-forge/commit/f031ab1) and [expanded sampling](https://github.com/cyb2oo2/verisec-forge/commit/48c60f5) precede the candidate executions in local development. All labels and source pairings were obtained prior to inference. The [protocol and roster](https://github.com/cyb2oo2/verisec-forge/commit/86d4b9e4c003dae0f33249bc0a29fe2b6f4c7350) were pushed to main before the three model runs. See the [corresponding GitHub run](https://github.com/cyb2oo2/verisec-forge/actions/runs/52615938000). Use `verify.py --design` with that revision. This is an investigator commitment, with no third-party administration.

The [forecast commit](https://github.com/cyb2oo2/verisec-forge/commit/98960fa) stores the candidate scores. The [scoring commit](https://github.com/cyb2oo2/verisec-forge/commit/74528dc) records the prespecified analysis and a separate post-score numerical check. Only the first runs contribute to the primary tables. The protocol, model outputs and release artifacts have nested byte-integrity checks. Narrative reports are outside those checks.

## Recreate the selected functions and prompts

The data acquisition scripts use Git with public GitHub connectivity. Tested with Go 1.25.5, CPython 3.13.14, requests 2.33.1, tree-sitter 0.25.2 and tree-sitter-go 0.25.0. Choose an empty directory for the first run. Restore loads bare Git objects for the 24 owners and verifies original declaration hashes, canonical views, the auxiliary static heuristics and all prompt hashes. No complete upstream package is checked out or imported.

```sh
python -m pip install requests==2.33.1 tree-sitter==0.25.2 tree-sitter-go==0.25.0
python -B verisec/invariance/restore.py outputs/invariance-check
python -B verisec/invariance/restore.py outputs/invariance-check --execute
```

The optional execute flag compiles and runs selected native declarations under process limits. Set `SEEK_GO` to an absolute Go binary from its installed bin directory if needed. Use a disposable environment without credentials for native replay. This is a narrow extractor, with no general sandbox guarantee. The first version uses the original declaration on the sorted domain. A second binary runs the comment-stripped and normalized function in reverse input order. The equality check covers both outputs and the matching-index predicate.

The [frame](frame.json) contains all 320 sampled revisions and metadata for the extracted candidates. The finite response vectors in [returns.json](returns.json) suffice to reconstruct the complete pairing without executing the 166 candidates again. The restoration command refetches selected implementations only. Live discovery with `fetch.py` is deliberately separate since default branches move.

## Model and numerical replication

Use the local model snapshots pinned in [models.json](../models.json). The runner accepts `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS` environment variables for snapshot directories. It also supports the local Hugging Face cache and `models/<short-name>/<revision>`. The original NF4 runs used PyTorch 2.11.0+cu130, CUDA 13.0, transformers 5.4.0, bitsandbytes 0.50.0, tokenizers 0.22.2 and accelerate 1.13.0 on a single RTX 4070 Ti. Checkpoint paths are local only. After source restoration, replace Q7 with Q1 or DS as needed.

```sh
python -B verisec/invariance/measure.py Q7 outputs/invariance-check --tokens --check
python -B verisec/invariance/measure.py Q7 outputs/invariance-check rerun
python -B verisec/invariance/recheck.py Q7 outputs/invariance-check rerun-single
```

The first command verifies every chat token hash for the selected model. The others write into separate new directories under `verisec/invariance`. Never overwrite the original evidence. For an independent run, compare the predictions with the following Python commands from `verisec/invariance`.

```python
from score import analysis, decode, questions, read
items, gold = questions()
new = read("rerun/Q7.json")
choices = {k: decode(new, k) for k in gold}
for task in ("literal", "lists", "go"):
    subset = [q for q in items if q["task"] == task]
    print(task, analysis(subset, gold, choices)["segmentation"]["slash"])
```

NF4, BF16 arithmetic, batch composition, kernels and padding can affect near ties. The [single-example audit](numerics.json) tokenizes the full answer, runs one transcript at a time without padding and repeats only the primary slash comparison. Exact equality with a new GPU run is not assumed.
