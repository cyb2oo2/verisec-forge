# Reproduction guide

Run from the repository root. Keep the verisec tree together. The [study directory](.) includes no model weights or complete external repositories.

## Offline checks

```sh
python -B -S verisec/identify/verify.py
python -B -S verisec/identify/publish.py --check
python -B -S verisec/identify/witness.py indent-string --tier tests
python -B -S verisec/identify/witness.py indent-string --only test.js@16
python -B -S verisec/identify/witness.py indent-string --only test.js@16 test.js@18
python -B -S verisec/identify/witness.py color-string --tier extended
```

Python 3.11+ standard library. No network, GPU or project execution. The first three indent-string checks should retain two, two and one candidate respectively. Without `--only` the tool uses all registered records. An empty `--only` supplies none. The hypothetical separator is synthesized from the pair, independent of which output belongs to the fix. A version label is never its justification. [explore.html](explore.html) can be downloaded and opened locally. It links to GitHub for external sources.

`verify.py` checks the release manifest, stage hashes and model log identities. It enumerates all subsets of all source IDs referenced by each predicate, validates the replays against the declared gates and recalculates [primary](results.json), [calibration](controls.json), [transfer](audit.json) and [sensitivity](sensitivity.json) results from the archived data. The locked observations themselves are taken as given in offline mode. Regenerating the pages requires `publish.py` without `--check`.

## Re-executing real revisions

Use a fresh cache, Git, Python with requests and a Node build supporting permissions, VM modules and TypeScript stripping. Recorded with Python 3.13.14 and Node 26.15.1. Inspect the locked code first and run historical sources in an isolated, disposable environment. The Node permission flags and custom module loader limit access. They are not a security boundary for arbitrary code.

```sh
python -B verisec/identify/verify.py --sources outputs/identify_v1
python -B verisec/identify/replay.py outputs/identify_v1
python -B verisec/identify/hue.py outputs/identify_v1
```

The first command fetches missing bare Git histories for the 13 selected projects. It verifies all parent bytes, record digests, lexical shortlists and the original prompt digests including the three model-specific reader sets. Replay checks parentage, assertion hashes and returned values, using [pinned tarballs](dependencies.json) with integrity checks and no dependency installation hooks. Equality uses the original adapted test assertions. Prior query detection compares serialized argument lists observed at the named entry point. It cannot exclude equivalent calls under another API or representation. No timing equality is required. The fast source test uses pinned revisions. The supplementary `mine.py` and `index.py` scan current tips and can drift. Original sampling details are retained in [screen.json](screen.json) and [cases.json](cases.json).

For the separate public issue audit use authenticated, read-only GitHub CLI access. Run after the preceding commands. Confirmed historical report lines are selected in `variants.py`. Live bodies can change or disappear, in which case the old hashes should fail verification. Keep downloaded text outside the release.

```sh
python -B verisec/identify/tracker.py outputs/identify_v1
python -B verisec/identify/variants.py outputs/identify_v1
python -B verisec/identify/verify.py --sources outputs/identify_v1 --issues
```

The time bound is the earlier of author and committer times. Search includes public issues, excluding PR discussions, comments and non-public channels. Issue bodies disclose outcomes. Keep them out of primary selection. Only hashes, dates, line selectors and matched expectations are retained here.

## GPU replication

Use the exact [checkpoint revisions](../models.json) in local Hugging Face snapshots, or set VERISEC_Q7, VERISEC_Q1 and VERISEC_DS to local snapshot directories. Recorded on an RTX 4070 Ti with CUDA 13.0, torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, accelerate 1.13.0, bitsandbytes 0.50.0, 4-bit NF4, bfloat16 compute and SDPA. Repeat for Q1 and DS. Add `--preflight` to check render and token lengths without loading weights. Transfer requires the optional issue cache.

```sh
python -B verisec/identify/infer.py Q7 rank outputs/identify_v1
python -B verisec/identify/infer.py Q7 read outputs/identify_v1
python -B verisec/identify/calibrate_infer.py Q7 calibration outputs/identify_v1
python -B verisec/identify/transfer_infer.py Q7 transfer outputs/identify_v1
```

Reruns default to `verisec/identify/rerun` and refuse to overwrite logs. The reader uses the archived rank logs, so a replication can compare each stage separately. Compare prompt IDs, logits, ties and decisions with [raw](raw). Different devices or libraries can change numerical results. Each model scored 312 binary ranking positions, 420 primary reading positions, 360 calibration positions and 240 transfer positions. Complete runs consumed 971,046 unpadded input tokens and 3,996 placements. Synchronized batch time totaled 118.8262 s with another 83.7602 s for loading. The 26 original direct invocations took 7.5366 ms inside Node, excluding process startup and test execution. The 136 transfer calls and associated inverses took 3.7125 ms in total. These are measured costs on this machine, not latency predictions. No full-suite or analyst wall-clock cost is inferred.

## Two collection incidents

The sealed private execution cache sorted JSON keys, while its pre-inference commitment used insertion order. [unseal.py](unseal.py) reconstructed the order from an independent deterministic replay, verified untimed equality, retained all original measurements and matched the original byte commitment. The private cache is unnecessary for any published check.

The ranking collector uses two columns. The primary reader and calibration collector stored four logits because six permutations were incorrectly used to slice the letters ABCD. The prompts only presented A, B, C. The original score module stopped at its dimension check before aggregation. The [schema adapter](measurement.py) uses only the three presented columns and leaves source logs untouched. Transfer logs have exactly three columns. Use `verify.py` for recomputation. Direct invocation of the original `score.py` cannot handle four-column logs.

## Ordering

[Sampling](https://github.com/cyb2oo2/verisec-forge/commit/6d43df3) → [calls](https://github.com/cyb2oo2/verisec-forge/commit/f35da02) → [source rules](https://github.com/cyb2oo2/verisec-forge/commit/bc1cf19) → [anonymous pairs](https://github.com/cyb2oo2/verisec-forge/commit/57db60d) → [reader logs](https://github.com/cyb2oo2/verisec-forge/commit/7d65a0a) → [blind controls](https://github.com/cyb2oo2/verisec-forge/commit/4a231d4) → [labels](https://github.com/cyb2oo2/verisec-forge/commit/34afdd0) → [adapter](https://github.com/cyb2oo2/verisec-forge/commit/4c6c00f) → [primary result](https://github.com/cyb2oo2/verisec-forge/commit/8d69770) → [external probes](https://github.com/cyb2oo2/verisec-forge/commit/269baee) → [hue prediction](https://github.com/cyb2oo2/verisec-forge/commit/4e9c694) → [retrospective controls](https://github.com/cyb2oo2/verisec-forge/commit/32274da). These are local Git sequence commitments pushed together. They cannot prove independent blinding or prevent prior knowledge.
