# Reproduction and external testing

Keep the whole `verisec/` tree. Use the repository root as working directory. The original [protocol commit](https://github.com/cyb2oo2/verisec-forge/commit/b7036679a56fb28fa5cf51299aab8a03700f2e0c) and [public workflow](https://github.com/cyb2oo2/verisec-forge/actions/runs/53008163988) predate inference. [Raw outputs](forecasts.lock.json) were committed before scoring. [Scope](SCOPE.md) adds two exploratory conditions on the same data after the first results were known.

## Offline audit

Python 3.11 or 3.13, standard library only. These commands do not download or execute third-party code.

```sh
python -B -S verisec/digits/verify.py
python -B -S verisec/digits/score.py --check
python -B -S verisec/digits/localize.py --check
python -B -S verisec/digits/publish.py --check
python -B -S verisec/digits/audit.py inspect b718178ed6b33f --model Q7
```

The verifier reselects the panel from the public screening records, regenerates every expected answer from the finite specifications, checks matching and calibration, checks saved score transformations, reconstructs both cohorts' primary counts and directly enumerates all 65,536 sign assignments per cohort in addition to the dynamic program used for scoring. It checks hashes and recomputes the exploratory table separately. The publication check regenerates the tables, source links and viewer byte for byte. Open [explore.html](explore.html) locally after downloading. No JavaScript libraries or external data are needed.

[panel.json](panel.json) contains the 160 pins, the filtered roster and all blocks. In [questions.json](questions.json) a key maps to a control or a program call. A block has answers a and b for sides 0 and 1. The two mask bits control inclusion of a and b, respectively. Order 1 swaps the two tuple positions. For side 1 the true and foil roles of the mask bits must be reversed in the tables. `base` has no assignment. The [source index](CASES.md) links to each original function.

For each key, `raw/{Q7,Q1,DS}.json` contains `raw = [ten logits, logZ]` and one record per setting `[decoded text, generated IDs, ten adjusted scores, adjusted logZ]`. For digit d, compute `exp(scores[d] - logZ)` for its first-token probability. The denominator covers the full vocabulary. The free integer parser allows an optional sign, one to six ASCII digits and one optional final period after trimming outer whitespace. Invalid answers stay in the denominator. The separate ten-digit readout breaks ties toward lower digits. The auxiliary `raw/scope.json` follows the same format. The archive omits full-vocabulary vectors and later-step vectors. It supports exact replay of these tables, not arbitrary new decoding settings.

## Rebuild inputs from upstream

Use CPython 3.13.14 with Git available. Use a disposable isolated environment for the optional execution step. The AST filter, event limits and isolated interpreter limit the work but are not an OS sandbox. No upstream repository package is imported or installed. Reproduction relies on continued availability of the 32 pinned commits. Keep their code and generated prompts local.

```sh
python -B verisec/digits/restore.py outputs/digits-rebuild --execute
python -B -S verisec/digits/audit.py export outputs/digits-rebuild outputs/digits-chats.jsonl
```

Omit `--execute` to only recover the normalized functions and check prompt and metadata hashes. With the flag the verifier additionally evaluates the original extracted and normalized declarations against 4,096 finite inputs per project, plus every displayed call. [acquire.py](acquire.py) is the historical collection script. It follows moving tips. Reproduction uses [restore.py](restore.py) with saved Git revisions.

## Grade another checkpoint

Send the exported system and user strings in separate chats. The export contains no answer key. Keep the returned ID outside the model context. Record every raw decoded text, including invalid and empty strings. Write one JSONL file per setting, with exactly two keys per line, for example `{"id":"001a775a9d079a7f","text":"3"}`. This line illustrates the file format only. Repeated, missing or unexpected IDs are rejected.

```sh
python -B -S verisec/digits/audit.py grade --off off.jsonl --full full.jsonl --generated generated.jsonl
```

Add `--json` for the entire free-integer report. The adapter checks coverage and scoring. For new tokenizers, independently verify the single-token assumption, number visibility, chat boundary, absence of truncation, and identical inputs across settings. Without control of the decoder, a hosted endpoint cannot be used as an equivalent intervention. Public cases are development data for any future study that has tuned to this release.

## Repeat GPU generation

The archive used an RTX 4070 Ti, Python 3.13.14, Torch 2.11.0+cu130, Transformers 5.4.0, tokenizers 0.22.2, bitsandbytes 0.50.0, accelerate 1.13.0 and NumPy 2.4.4. Use exact local [model revisions](../models.json) under `models/<checkpoint basename>/<revision>`, in the standard Hugging Face snapshot cache, or via `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS` as absolute directories. The runner does not download model weights. NF4 with BF16 compute and SDPA can be sensitive to software, hardware and batch composition.

```sh
python -B verisec/digits/chats.py outputs/digits-rebuild
python -B verisec/digits/run.py Q7 outputs/digits-rebuild outputs/digits-new
python -B verisec/digits/run.py Q1 outputs/digits-rebuild outputs/digits-new
python -B verisec/digits/run.py DS outputs/digits-rebuild outputs/digits-new
python -B verisec/digits/scope.py outputs/digits-rebuild outputs/digits-new/scope.json
```

The token audit checks the complete formatted prompts for all three tokenizers. The new logs are written separately. Timings will differ. The frozen verifier reads the archived runs. To grade a fresh standard run, place this script in the repository root and run it with Python.

```python
from pathlib import Path
import sys
sys.path.insert(0, "verisec/digits")
from score import ARMS, MODELS, analysis, read, readings

for model in MODELS:
    raw = read(Path("outputs/digits-new").resolve() / (model + ".json"))["answers"]
    result = analysis({a: readings(raw, a, "free") for a in ARMS},
                      read("questions.json"), read("panel.json"))
    print(model, result["passes_both"], result == read("results.json")[model]["free"])
```

To compare fresh localization logs, compare their `answers` field directly with `raw/scope.json`. Do not overwrite the sealed artifacts or silently substitute retuned outputs.
