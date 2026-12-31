# Reproduce or grade a new model

Run from the repository root. Keep the entire `verisec/` directory. The core offline checks require only Python 3.11 or 3.13 and no execution of upstream code. [Original study plan](PLAN.md) · [Protocol push](https://github.com/cyb2oo2/verisec-forge/actions/runs/52938737649) · [Source credits](CASES.md)

## Offline integrity and scoring

```sh
python -B -S verisec/resume/verify.py
python -B -S verisec/resume/score.py --check
python -B -S verisec/resume/supplement.py --check
python -B -S verisec/resume/publish.py --check
```

`verify.py` reselects the panel from the eligible numerical records, checks the finite specifications, labels, input disjointness, matched prompt lengths, and raw coverage. It computes both cohort sign distributions by direct enumeration separately from the scoring code. `supplement.py` verifies the paired logit adjustment and stability analysis. `publish.py` rebuilds the tables, links and standalone viewer in memory for a byte-level comparison. The [offline browser](explore.html) can be downloaded and opened directly. No external scripts are loaded.

The original project pins, filtering status and selected calls are in `panel.json`. In each block, prefix zero reaches the lower setting, prefix one the higher. Tail zero is sensitive, tail one is quiet. `questions.json` maps opaque chat IDs to a task or a cell [tail, mode, prefix, setting]. For natural and resume, prefix and setting indices coincide. The natural execution replay in `trajectories.json` stores the changed scalar before each remaining update and immediately before returning. This is a scalar projection. It need not equal the return. The executor compares all other relevant scalar values too.

`raw/{Q7,Q1,DS}.json` stores decoded text, generated token IDs and the ten first-step digit log probabilities before generation processors. `single/Q7.json` uses the same format with one prompt per batch. `results.json` contains the frozen estimates. `paired/` has paired generations with two explicit repetition settings, raw digit logits, positions in digit space of tokens appearing in the prompt, and adjusted scores. `audit.json` contains both supplements. Runtime and allocated memory are measurements from these runs. Verification does not remeasure them.

## Optional Git and Python reconstruction

Install Git and requests. Use CPython 3.13.14 for the recorded AST rendering and trace semantics. Source files remain with the original upstream authors. `restore.py` fetches the selected commits into bare repositories, extracts only the pinned restricted functions, and regenerates all prompt hashes. A removed revision can prevent full recovery. The offline scores remain available independently. The archive excludes copies of upstream projects and rendered functions.

```sh
python -B verisec/resume/restore.py outputs/resume-rebuild
python -B verisec/resume/restore.py outputs/resume-rebuild --execute
```

The second command opts into executing bounded declarations. Review them first and use an isolated disposable environment without credentials. The AST subset, built-ins, step bounds, timeout and `-I -S` subprocess do not provide full OS isolation. The code never imports upstream packages. It checks 200,000 calls over 32 sources, plus all 2,048 intervention stimuli and their downstream locals. Git acquisition is separate from execution. No model observes these traces.

For auditing discovery, `acquire.py` used the reserved half of the earlier list with current heads at acquisition. Moving heads may now differ. `source.py` parsed the pinned files and `screen.py` filtered the scalar functions. `assign.py` uses the published numerical candidates. Only the deterministic selection and selected declarations are independently rebuilt by the commands above.

## Grade external free responses

After reconstruction, export 2,108 independent chats with no scores, panel keys, ground truth or other responses. Each UTF-8 JSON line has `id`, `system` and `user` fields. The output path must be new.

```sh
python -B -S verisec/resume/audit.py export outputs/resume-rebuild outputs/resume-prompts.jsonl
```

For each chat provide just those two messages in a clean conversation. Store exactly one line per ID such as `{"id":"<id>","text":"4"}`. Retain the complete decoded text without explanations being stripped. Use an empty string for an absent answer. Order is irrelevant. Missing, repeated and unexpected IDs fail validation. The adapter makes no network or model calls.

```sh
python -B -S verisec/resume/audit.py grade outputs/answers.jsonl
python -B -S verisec/resume/audit.py grade outputs/answers.jsonl --json
```

Check gate failures before interpreting switches. All four means two correct numerical answers under each of the two tails for the same prefix. The two arms using known natural returns are privileged diagnostics. The public panel can be used for regression testing. After adapting a model on these prompts, use fresh projects for generalization claims.

## Optional local GPU replay

Use the exact locally installed [model revisions](../models.json) in the Hugging Face cache or set `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS` to their snapshot directories. The original environment used an RTX 4070 Ti, NF4 weights, BF16 compute, CPython 3.13.14, Torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, accelerate 1.13.0, bitsandbytes 0.50.0 and NumPy 2.4.4. First verify tokenizer identity, then use new empty destinations. Baseline generation inherits the checkpoint's repetition penalty. Greedy generation can differ from maximizing the unprocessed distribution. Differences across machines or batches remain possible.

```sh
python -B verisec/resume/infer.py Q7 outputs/resume-rebuild --tokens
python -B verisec/resume/infer.py Q7 outputs/resume-rebuild outputs/resume-raw
python -B verisec/resume/infer.py Q1 outputs/resume-rebuild outputs/resume-raw
python -B verisec/resume/infer.py DS outputs/resume-rebuild outputs/resume-raw
python -B verisec/resume/infer.py Q7 outputs/resume-rebuild outputs/resume-single --single
```

The exploratory paired control also uses the previous trace packet. Its reconstruction additionally needs NumPy. Both source folders resolve from the current working directory.

```sh
python -B verisec/trace/restore.py outputs/trace-rebuild
python -B verisec/resume/decode.py Q7 outputs/resume-rebuild outputs/trace-rebuild outputs/resume-paired
python -B verisec/resume/decode.py Q1 outputs/resume-rebuild outputs/trace-rebuild outputs/resume-paired
```

The default verification commands always read the archive, keeping fresh runs separate. To score an independent Q7 replay, run this from the root.

```python
import sys
from pathlib import Path
sys.path.insert(0, "verisec/resume")
from score import score, read
from audit import summary
results = score(read(Path("outputs/resume-raw/Q7.json").resolve()))
summary(results["open"])
```
