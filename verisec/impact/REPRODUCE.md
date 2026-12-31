# Audit the experiment or rank another set of tests

Run from the repository root with the full `verisec/` directory. The CPU-only backtest is also usable as a single standalone script. The [design commit](https://github.com/cyb2oo2/verisec-forge/commit/9c3e84e99fba1749dbe98c9c3d0c2e19228ac559) has a [public workflow record](https://github.com/cyb2oo2/verisec-forge/actions/runs/53018411717).

## Backtest a policy in one command

```sh
python -B -S verisec/impact/budget.py verisec/impact/backtest.jsonl -k 4
```

Use your own JSONL in place of [backtest.jsonl](backtest.jsonl). Each group is one historical change with a full pool of completed, distinct tests. Each test has a boolean result and numeric priority scores recorded without consulting that result. Larger values run first. For example, save the following as `history.jsonl` and use `-k 1`.

```json
{"group":"revision-a","id":"case-1","changed":false,"scores":{"history":0.9,"new_policy":0.3}}
{"group":"revision-a","id":"case-2","changed":true,"scores":{"history":0.1,"new_policy":0.8}}
```

The example gives zero and one hit respectively, against 0.5 expected by chance. The tool reports hits, misses, precision, recall, groups with at least one hit and the maximum attainable hits under a fixed count per group. For ties it computes the exact expected credit under uniform selection, including the probability that a group has any hit. Recall is null when there are no positives. Complete logs matter. A skipped test has an unknown outcome. Do not enter it as a negative. This tool assumes equal test counts per budget and does not optimize unequal durations or parallel workers.

## Verify the archive offline

```sh
python -B -S verisec/impact/verify.py
python -B -S verisec/impact/summary.py --check
python -B -S verisec/impact/costs.py --check
python -B -S verisec/impact/publish.py --check
```

These use Python 3.11 or 3.13 and the standard library. The verifier repeats allocation from the stored eligibility table, checks independent specifications, disjoint inputs, logs and token signatures, rebuilds statistics, then recomputes both primary owner contrasts with an independent parser, cutoff inclusion probabilities and explicit sign enumeration. The publication check reproduces the case register, numeric tables, backtest rows and interactive report. Open [explore.html](explore.html) after downloading. The page has no third-party scripts.

The [original forecast seal](forecast-original.json) is retained. After scoring, first use of the separate deployment command exposed a missing JSON import before any model invocation. The [current seal](forecasts.lock.json) changes only the hash of `rank_run.py`. The publication check confirms the old bytes are obtained by deleting that one import. All four main prediction files, inputs and primary scoring code retained their original hashes.

## Recover upstream inputs and execute

Use CPython 3.13.14, Git and requests. [CASES.md](CASES.md) credits every upstream declaration. Keep reconstructed third-party code local. Use a disposable isolated environment for execution. The AST filter, restricted interpreter globals and event limits are not an OS sandbox. No repository module is installed or imported.

```sh
python -B verisec/impact/restore.py outputs/impact-rebuild --execute
python -B -S verisec/impact/lexical.py outputs/impact-rebuild --check
python -B -S verisec/impact/rank_run.py export outputs/impact-rebuild outputs/impact-queries.jsonl
```

Omit `--execute` to only rebuild the 30 selected declarations and 2,700 opaque prompts by commit. With execution, the worker checks old and revised behavior, renaming and old-only instrumentation for every evaluation input. The independent bounded specification covers only the declared domain. The public roster retains screening failures and behavioral hashes. The source discovery script follows moving tips, so use `restore.py` for replication. Rebuilding upstream code depends on continued access to the pinned Git objects.

## Run on a GPU

Frozen models and revisions are in [reader.py](reader.py) and [models.json](../models.json). Set `VERISEC_Q7`, `VERISEC_Q3`, `VERISEC_N2` or `VERISEC_DS` to the matching local snapshot directory. Local `models/<basename>/<revision>` and the Hugging Face snapshot cache are also searched. There are no automatic weight downloads. The original system used Python 3.13.14 on an RTX 4070 Ti, PyTorch 2.11.0+cu130, Transformers 5.4.0, tokenizers 0.22.2, bitsandbytes 0.50.0, accelerate 1.13.0, NumPy 2.4.4. Q7 uses NF4 and BF16 compute. Other models use BF16. Backends and batch composition may change outputs.

```sh
python -B verisec/impact/restore.py outputs/impact-rebuild --tokens
python -B verisec/impact/rank_run.py rank outputs/impact-queries.jsonl outputs/production-ranking.json -k 4
python -B verisec/impact/reader.py Q7 outputs/impact-dev
python -B verisec/impact/collect_run.py Q7 outputs/impact-rebuild outputs/impact-new
```

Repeat the last two commands with Q3, N2 and DS for the other checkpoints. The main runner keeps the archived [interface choice](CALIBRATION.md) and writes fresh outputs to a separate directory. Each [raw run](raw/Q7.json) maps opaque keys to decoded text, generated IDs, ten first-step digit logits and the full-vocabulary log normalizer. Compare fresh `answers` against these records separately from elapsed times. A sample script for a fresh run, saved at the repository root, follows.

```python
import sys
from pathlib import Path
sys.path.insert(0, "verisec/impact")
from endpoints import endpoints, read
new = read(Path("outputs/impact-new/Q7.json").resolve())
results, _ = endpoints("Q7", new["answers"], read("panel.json"), read("truth.json"))
print(results["replication"], results["groups"] == read("results.json")["Q7"]["groups"])
```

## Use the prefill selector on other inputs

The GPU ranker accepts local JSONL records like this one. Keep each group's pair of sources constant, use globally unique test IDs, and provide at least k inputs per group. Functions must be named `evaluate` and accept a list of integers. Code is treated as text. Avoid sensitive code in logs. There is no shell execution or interpretation of the submitted functions.

```json
{"group":"edit","id":"t1","old":"def evaluate(items):\n    return max(items)","new":"def evaluate(items):\n    return min(items)","input":[1,1,2,1]}
```

Rank this single record with `-k 1`. The result contains selected IDs, scores and timings. The policy measures shift in digit and other-token probability mass. It is intended for short integer returns. No evidence here warrants skipping tests in a real pipeline. With cached model vectors you can instead use the standard-library [prioritize.py](prioritize.py) on records containing `id`, `old` and `new`, each side represented by `[[ten digit logits], logZ]`. Use `--method local` with a trace of [hits, local disagreements, magnitude] to replay the old-program baseline. CLI ties are broken by ID. The research analysis gives fractional credit for ties, avoiding accidental benefits from an identifier.
