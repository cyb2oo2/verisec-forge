# Reproducing the contract study

## Offline checks

In a full checkout of the repository, use Python 3.11 or 3.13. The verification path requires only the standard library. It compares predictions, not timing reruns.

```sh
python -B -S verisec/contracts/verify.py
python -B -S verisec/contracts/robust.py
python -B -S verisec/contracts/publish.py --check
```

The first script verifies file hashes, source and project alias disjointness relative to the retained index, the 16/8 partition, trace identity, lexical matching, inactive/live scopes, balanced edit identity, reversal, prompt inventories, score matrices, per-project paired estimates, and the 24 alternative values. An independent readout recomputes the winning option from every rotation and compares the recorded predictions. The second script checks the [post-score tie and label sensitivity analysis](ROBUSTNESS.md). The last script regenerates the complete numerical appendix and viewer in memory.

Open [explore.html](explore.html) in a local browser. The project switcher, evidence controls and order reversal only replay recorded outcomes. No conclusions are inferred by the browser. The viewer is self-contained. Upstream package links require network access.

## Check actual execution

For an exact reconstruction use CPython 3.13.14 because the program rendering uses the standard library AST unparser. Run from the repository root. Use a separate environment containing requests, as in the original run.

```sh
python -m pip install requests==2.33.1
python -B verisec/contracts/extract.py outputs/contract-replay --fetch
```

[Source pins](projects.json) contain immutable PyPI file URLs, archive and member SHA-256 checksums, function locations, helper names and docstring hashes. The extractor fetches one archive per project, reads only the selected member into the cache and verifies the reviewed bytes before compiling selected definitions. It installs no upstream packages and does not import their repositories. Trusted, pinned definitions are compiled locally. This does not provide arbitrary-code isolation. Original repository links are included where available. The [screening ledger](screening.json) lists names outside the final purposive sample. Only current distribution metadata and one package snapshot per selected project were needed. Repairs were never the labels.

Args in [projects.json](projects.json) are portable JSON descriptions. The adapters reconstruct a duration of 7.5 seconds and three Python datetime objects, rendering datetime results as ISO text. All remaining functions use direct positional arguments. Inputs and output types are frozen. The two follow-ups per project were chosen to straddle equality. They are not frequencies from a production workload.

## Optional model replay

The three local snapshots are specified in [models.json](../models.json). Set `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS` to locally authorized directories if the paths do not follow the conventions in [infer.py](infer.py). The measured environment used Python 3.13.14 on Windows, torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, accelerate 1.13.0 and bitsandbytes 0.50.0. The three models are [Qwen2.5-Coder 7B](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct), [Qwen2.5-Coder 1.5B](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct) and [DeepSeek Coder 1.3B](https://huggingface.co/deepseek-ai/deepseek-coder-1.3b-instruct). No training or retrieval. Generation is limited to scoring option letters. The logs preserve scores for all placements and hashes of the complete input-token arrays. No model weights or upstream source snapshots are distributed here.

```sh
python -B verisec/contracts/replay_tokens.py outputs/contract-replay
python -B verisec/contracts/infer.py Q7 outputs/contract-replay
python -B verisec/contracts/domain.py Q7
python -B verisec/contracts/rename_probe.py Q7
```

Repeat the last three commands for Q1 and DS. Default fresh outputs are in `verisec/contracts/rerun` , `verisec/contracts/rerun-domain` and `verisec/contracts/rerun-names`. Never replace the original archives for a fresh run. Token verification needs tokenizers only. Inference additionally requires the quantized model stack and an NVIDIA GPU. Slight numerical differences across environments may change a near tie. Check the recorded score vectors for reproducibility of decisions. Actual execution, prompt reconstruction and recorded-token validation are separate from the offline scorer.

## Provenance and record layout

|Material|Purpose|
|---|---|
|[PLAN.md](PLAN.md), [ENDPOINTS.md](ENDPOINTS.md), [protocol.lock.json](protocol.lock.json)|Pre-source design, then final fixed sample and measurement details|
|[Raw scores](raw), [primary seal](predictions.lock.json)|First complete primary runs and unseen confirmation runs|
|[DOMAIN.md](DOMAIN.md), [domain.lock.json](domain.lock.json), [alternative formulas](witness.py)|Additional semantic test specified during inference, before reading outcomes|
|[Domain scores](domain_raw), [domain seal](domain_predictions.lock.json)|Full raw policy and value-choice records|
|[Main statistics](results.json), [traces](traces.json), [domain results](domain_results.json), [domain traces](domain_traces.json)|Counts, confusion matrices, timings, bootstrap intervals and item-level results|
|[Release manifest](release.lock.json)|Checksums linking the sources, inference, scoring and rendering code|

All scenario wording was written for this study. Do not interpret incompatible contracts as bugs or contradictory statements by the original developers. The real implementation constrains the observation, while the experimental policy determines the intended behavior. Local commits and checksums document the sequence of work. They are not external preregistration or independently trusted timestamps.
