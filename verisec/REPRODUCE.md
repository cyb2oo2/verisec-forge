# Reproducing verisec

Run from the repository root. A local checkout preserves LF endings under this directory. The study is independent of the earlier training package.

## 1　Offline verification

Python 3.11 or newer, standard library only. The recorded environment was Python 3.13 on Windows. Keep assertions enabled.

```sh
python -B -S verisec/verify.py
python -B -S verisec/build_report.py --check
```

The first command verifies the lock chain, re-parses every original completion, recomputes menu choices from raw logits, reconstructs 45 policy configurations on nine slates, enumerates uniform random baselines, and verifies counterbalanced selections. It cross-checks 540 reference outputs using independent restricted-domain formulae and verifies author targets and prior examples. The second command rebuilds the tables and dashboard in memory. Open [explore.html](explore.html) from disk to inspect twelve representative comparisons. The browser needs no network access except when following source links.

The offline audit trusts the published execution observations. Use the next step to check the provenance of those observations. Content hashes detect drift within the release. They are not third-party attestations of when a hypothesis was proposed.

## 2　Rebuild and execute the audited upstream units

Use a separate Python 3.13 environment. Dependencies used for source reconstruction were pyarrow 23.0.1, requests 2.33.1, pandas 2.2.3, pytz 2025.2 and numpy 2.4.4. A newer pandas may reject the historical H and T aliases. No upstream project install is required.

```sh
python -m pip install pyarrow==23.0.1 requests==2.33.1 pandas==2.2.3 pytz==2025.2 numpy==2.4.4
python verisec/sources.py outputs/oracle-cache --fetch
python verisec/executor.py outputs/oracle-cache
```

The first script fetches approximately 211 MB of pinned test shards plus 24 base files. Network access to GitHub raw content and Hugging Face is required on a cold cache. For existing shards use `--shards DIRECTORY`. A warm cache works without `--fetch`. See [source pins](origins.json), [pre-change evidence links](source_audit.json) and [adapter definitions](design.py). One-based rows are counted independently in each split. Every Git blob prefix and both SHA-256 file digests are checked. The old index is represented as SHA-256 hashes of normalized aliases to avoid redistributing unrelated project names. Its coverage depends on the prior research archive.

The executor compiles only selected definitions from the exact reviewed source bytes. It uses a fixed clock, a position record, a field adapter, a single-entry name table, a dispatch predicate, direct angle calls and an isolated datetime branch as documented in [executor.py](executor.py). Other project code and generated expressions do not execute in this process. This is a trust boundary for reviewed files, not a general-purpose Python sandbox. The command compares every logical observation, including value types, against the saved run. Runtime measurements will differ.

## 3　Optional GPU inference

The local machine used torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, bitsandbytes 0.50.0 and accelerate 1.13.0. Provide locally authorized snapshots matching [models.json](models.json) under `models/<last name component>/<revision>`, the standard Hugging Face cache, or environment variables `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS`. No remote model code is requested. Model authors supply the checkpoints. We include no weights or project source archives.

```sh
python verisec/generate.py Q7
python verisec/diagnostic.py Q7
```

Repeat for Q1 and DS. Compare the new logs in `verisec/rerun` and `verisec/rerun/supplement` with [primary logs](raw) and [diagnostic logs](bounded). The primary arm uses greedy generation capped at 112 new tokens. The structured arm scores all cyclic menu rotations at one token per rotation. The Q7 stub extension uses 48 new tokens. Numerical ties, hardware, batching, tokenizers and runtime versions can change predictions. The archived raw choices are authoritative for replay of this run.

The post-hoc intervention in [order.py](order.py) exchanges the two descriptions while preserving their labels. In a disposable copy run `python verisec/order.py Q1`, then repeat for Q7 and DS. This replaces the copied order logs. Q7 also emits stubs on this path. Those stubs do not enter the selection comparison. Do not rerun freeze or recording commands on an archival copy. A fresh scientific run should use a new directory and lock its own hypotheses and seed.

## 4　Record layout

|Files|Role|
|---|---|
|[Primary plan](PROTOCOL.md), [interface addendum](SUPPLEMENT.md), [position addendum](ORDER.md)|Decision chronology and review limits|
|[Initial lock](protocol.lock.json), [prediction lock and seed](decisions.lock.json), [supplement](supplement.lock.json), [routing](routes.lock.json), [ordering](order.lock.json), [release](release.lock.json)|Chained checksums for versioned inputs and outputs|
|[Language](expressions.py), [policies](policies.py)|Allowlisted Boolean expression interpreter and one-version decisions|
|[Observations](observations.json), [paired verdicts](decisions.json), [results](results.json)|Observed calls, evidence, intervals and per-project paired differences|
|[Sensitivity](sensitivity.json), [order generations](order), [CPU timing](cpu_ns.json)|Post-hoc checks and timing details|
|[Scorer](score.py), [endpoint audit](analysis.py), [independent checks](verify.py)|Deterministic analysis and reference checks|

Time measurements charge a fixed six target executions per version and amortize each hypothesis over its pair. Logs include model loads, non-padding token counts and padded batch sizes. CPU decision times include rule interpretation and paired accounting. The aggregate experiment used 1,080 suite calls plus 46 audit calls. No dollar, electricity, or whole-CI cost is inferred.

## Attribution

The dataset and its source projects remain the work of their respective authors. See [Nebius SWE-rebench](https://huggingface.co/datasets/nebius/SWE-rebench) and the exact [upstream change links](TABLES.md). License metadata in the manifest is carried from the dataset and can be missing. This release contains links, hashes, short researcher summaries, adapters and derived observations. Checkpoint sources are [Qwen2.5-Coder 7B](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct), [Qwen2.5-Coder 1.5B](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct) and [DeepSeek Coder 1.3B](https://huggingface.co/deepseek-ai/deepseek-coder-1.3b-instruct).
