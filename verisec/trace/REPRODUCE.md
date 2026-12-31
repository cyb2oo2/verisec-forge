# Reproduce the crossed return study

Run from the repository root. [Results](TABLES.md) · [Source pins](CASES.md) · [Frozen scoring plan](PROTOCOL.md) · [Design push](https://github.com/cyb2oo2/verisec-forge/actions/runs/52926527687)

## Offline score and integrity audit

Python 3.11 or 3.13, standard library. Keep all of `verisec/` because the source exclusion list reads prior studies. These commands require no model, source download or installation. The browser is one local file. Download [explore.html](explore.html) and open it directly.

```sh
python -B -S verisec/trace/verify.py
python -B -S verisec/trace/publish.py --check
python -B -S verisec/trace/diagnostics.py --check
python -B -S verisec/trace/single.py --check
```

`verify.py` checks the protocol, forecast and release hashes, source roster, domain labels, crossing and split, raw answers and recorded scores. The printed timing and memory values are measurements from the saved runs. Offline verification checks their consistency. `publish.py --check` reconstructs the evidence tables, source index and browser. `diagnostics.py` and `single.py` are post-score analyses and do not change the locked verdicts. The six portable regression tests also run with `python -m pytest -q tests/test_verisec_trace.py`.

The source frame contains Git revisions, line anchors and normalized hashes. It does not redistribute upstream modules or complete task prompts. Inspect `catalog.json` for case IDs, question IDs, task types, truth labels and hashes. Use `raw/Q7.json` for the actual answers and token scores. Each `free` entry is [decoded text, generated token count]. Each `scores` entry stores conditional natural log probabilities in candidate order No. then Yes. and token order word, punctuation, end. Each `inputs` entry contains a length and a digest. Test results are in `results.json` under the model code and `trials`. For example, case `678ba5df4839474` is the first cell of the offline browser.

## Blind probe refit

With NumPy installed, tested with 2.4.4, these commands also fit the saved cosine matrices and check the control predictions. The main check repeats fitting with target rows reduced to split membership only.

```sh
python -B verisec/trace/verify.py --refit
python -B verisec/trace/single.py --refit --check
```

Each model's `.f32` file holds little-endian float32 cosines in row-major order with shape (2, 4, 240, 240). The axes are verdict then value, four increasing depths, then two case axes sorted by the published `order`. The lexical kernel has shape (240, 240). No generated answer tokens enter the feature pass. An independent probe can learn a rule of its own. A linear readout does not establish causal use by a language model.

## Optional source recovery

Use Git, requests, NumPy and CPython 3.13.14 for the original syntax rendering and line-event environment. Create a fresh directory path. Recovery fetches each of the 60 selected immutable revisions as bare Git data. The default checks standardized declaration hashes, all 936 question hashes, the inference packet and the lexical kernel. A disappeared commit can prevent full reconstruction. `collect.py` follows moving tips for new studies and will not reconstruct this frame.

```sh
python -B verisec/trace/restore.py outputs/trace-rebuild
python -B verisec/trace/restore.py outputs/trace-rebuild --execute
```

Review the pinned declarations before opting into execution. Use a disposable, resource-limited environment with no credentials. The second command uses `-I -S`, restricted syntax and builtins, step checks and a subprocess timeout. These checks provide no full OS isolation. Only the extracted declarations are executed. No upstream module, package installer or test suite is invoked. The line-event observer independently checks the 240 selected traces. Keep the rebuilt sources and prompts locally.

## Evaluate another model

After reconstruction, export the main set and optional disclosed-result controls separately. The destination files must be new. The tool makes no provider calls.

```sh
python -B -S verisec/trace/audit_answers.py export outputs/trace-rebuild outputs/primary.jsonl
python -B -S verisec/trace/audit_answers.py export outputs/trace-rebuild outputs/given.jsonl --oracle
```

Each UTF-8 line contains only `id`, `system` and `user`. Use an independent fresh chat for each line, with only the two messages included. The primary file has 72 basic calibration questions and five questions on each of the 96 held-out calls. The optional control file has 96 more prompts which disclose the actual return. Keep the control answers separate until primary predictions have been sealed. The study used greedy generation with at most 12 new tokens. Report any differences, especially access to execution, longer reasoning and pricing. Labels have been public since the protocol freeze. Treat this fixed set as a diagnostic if used for development.

Return one line per ID in any order, e.g. `{"id":"<same id>","text":"Yes"}`. Keep the exact decoded text even if it cannot be parsed. Use an empty string for a missing response. The grader rejects duplicate, missing and unexpected IDs. It grades complete free responses only. It does not infer token likelihoods or hidden states.

```sh
python -B -S verisec/trace/audit_answers.py score outputs/answers.jsonl
python -B -S verisec/trace/audit_answers.py score outputs/answers.jsonl --oracle outputs/control-answers.jsonl
```

Read calibration gates before comparing scores. Check `valid_pairs` alongside `contradictions` and `jointly_correct`. A low conflict count is uninformative if the responses were invalid. `numeric_gate` compares the open number with the claim by construction. It can get a claim right even when the number is wrong.

## Optional neural replay

Exact revisions appear in [models.json](../models.json). Use local authorized checkpoints in the Hugging Face cache or set `VERISEC_Q7`, `VERISEC_Q1`, `VERISEC_DS` to the respective snapshot directories. The inference code is local-only. The recorded setup used Python 3.13.14, Torch 2.11.0+cu130, CUDA 13.0, transformers 5.4.0, tokenizers 0.22.2, accelerate 1.13.0, bitsandbytes 0.50.0, NumPy 2.4.4, RTX 4070 Ti. Results may drift across kernels, hardware or batching. The following checks verify prompt token IDs and answer boundaries against all saved input signatures.

```sh
python -B verisec/trace/infer.py Q7 outputs/trace-rebuild --tokens --check
python -B verisec/trace/infer.py Q1 outputs/trace-rebuild --tokens --check
python -B verisec/trace/infer.py DS outputs/trace-rebuild --tokens --check
```

Use a separate empty output directory. Relative inference destinations resolve from `verisec/trace/`. These examples leave the sealed recordings intact and write to `outputs/trace-rerun`. The default audit commands always grade the archived data. A new run does not overwrite it.

```sh
python -B verisec/trace/infer.py Q7 outputs/trace-rebuild ../../outputs/trace-rerun
python -B verisec/trace/infer.py Q1 outputs/trace-rebuild ../../outputs/trace-rerun
python -B verisec/trace/infer.py DS outputs/trace-rebuild ../../outputs/trace-rerun
```

For a fresh Q7 free-response score, run this Python snippet from the root. It keeps the training and disclosed-result prompts out of primary scoring.

```python
from pathlib import Path
import json
import sys
sys.path.insert(0, "verisec/trace")
from audit_answers import audit, keys, read
q = read("catalog.json")
raw = json.loads(Path("outputs/trace-rerun/Q7.json").read_bytes())
print(audit(q, {k: raw["free"][k][0] for k in keys(q)}))
```
