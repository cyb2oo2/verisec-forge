# Reproduction and reuse

Run from repository root with the verisec tree intact. No model, external tool, network or third-party package is needed for the first group.

## Standard-library replay, Python 3.11+

```sh
python -B -S verisec/clarify/verify.py
python -B -S verisec/clarify/audit.py
python -B -S verisec/clarify/publish.py --check
python -B -S verisec/clarify/bench.py
```

The checks bind stage and release hashes, reconstruct choices from every stored logit vector, verify disjoint owners, replay subset elimination and scoring, and validate the supplemental diagnostics. The masking check replaces unpurchased answers including the target, testing every first-round state and every possible first query with its actual reply. It also deletes future forecasts in old-only mode. It does not test pretraining overlap or temporal selection of the menu. A second implementation verifies 3,796 planner states. Local source context is represented by digests in the public archive. Full prompt reconstruction requires the optional source step. CPU timings can vary.

## Use the planner

Open the downloaded [offline explorer](explore.html) or choose evidence IDs interactively. IDs 1 and 2 are never legal questions. Try switching the candidate family while keeping the same reply.

```sh
python -B -S verisec/clarify/ask.py --example short-number --mode closed
python -B -S verisec/clarify/ask.py --example short-number --mode closed --asked 6
python -B -S verisec/clarify/ask.py --example short-number --mode old --asked 6
python -B -S verisec/clarify/ask.py --example from-exponential --mode old --asked 3
python -B -S verisec/clarify/ask.py --file verisec/clarify/example.json
```

To supply independent forecasts, give each question a distinct string ID. Each row begins with the target prediction, followed by one prediction per question in order. A cell is `{"value": result}` or `{}` for unavailable, so JSON null remains a normal value. Supply obtained replies in `answers` using question IDs and unwrapped JSON values. The tool evaluates no code. It merges duplicate rows, removes contradictions, returns remaining target ambiguity and ranks possible questions by target information, then by response entropy and lexical question ID. This small utility stops on consensus. The experiment always purchased two answers, with further structural tiebreaks, to test whether consensus survives.

A conditional result depends on the candidate family. A refuted result means every remaining hypothesis has failed. Ambiguous with no suggested question calls for new evidence. Uniform weighting of forecast rows is a modeling decision. Use consistent JSON number formatting and argument semantics.

## Rebuild from the upstream Git histories

Recorded on Windows with Python 3.13.14, tree-sitter 0.25.2, tree-sitter-javascript 0.25.0, requests, Git and Node 26.15.1. This optional step downloads the selected project histories, checks pinned parentage and blobs, reconstructs assertions, re-executes both versions, and checks every prompt digest. Run in an isolated disposable environment after reviewing the pinned source. A restricted Node child uses permissions, module allowlists, per-call and process timeouts. These measures do not make arbitrary JavaScript safe. There are no npm installation scripts. Read-only archive retrieval respects configured proxy settings.

```sh
python -B verisec/clarify/verify.py --sources outputs/clarify_v1
python -B verisec/clarify/audit.py outputs/clarify_v1
```

The cache contains Git mirrors and local excerpts. It is intentionally outside this release. Source verification creates a pending cache if absent. Preserve that cache for GPU replication. The published files retain inputs, digests, line references and measurements. Library bodies and full issue text are not bundled. Git references and assertions are linked in [CASES.md](CASES.md). The [original repository screen](frame.json) records the resolved sampling frame. Repeating collect.py and mine.py follows live heads and can drift. Source verification uses the frozen revisions instead. Node and locale differences can affect formatting. The recorded equality criterion compares ordinary JSON-domain values. Errors, timeouts and unsupported outputs are unavailable. The two identity passes check for state drift. The reserved-example study is separately executable via holdout.py with the cache directory.

## GPU rerun after source verification

Use the immutable [model revisions](../models.json) from local Hugging Face snapshots or set VERISEC_Q7, VERISEC_Q1 and VERISEC_DS to the snapshot directories. Versions are retained in each log. The machine used torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, bitsandbytes 0.50.0 and accelerate 1.13.0. Inference used NF4, bfloat16 compute and SDPA on an RTX 4070 Ti. The run scores every cyclic label placement, with a check for exact tokenizer round trips. The first stage uses no hidden answer. After each purchase the engine removes inconsistent programs before rendering the next state. Do not rerun against a different public cache without rechecking source digests.

```sh
python -B verisec/clarify/tiled.py Q7 outputs/clarify_v1
python -B verisec/clarify/tiled.py Q1 outputs/clarify_v1
python -B verisec/clarify/tiled.py DS outputs/clarify_v1
python -B verisec/clarify/switch.py outputs/clarify_v1 rerun-switch
```

Use `--probe` on tiled.py for a no-weights render check with placeholder first choices. The regular launcher writes to the rerun subdirectory and refuses to overwrite completed logs. Changes in runtime or device can perturb logits. The [initial interrupted attempt](TILING.md) took roughly 15 minutes of process wall time before the memory schedule changed. It is excluded from the completed measurements. The three completed main runs used 1,737,024 unpadded tokens, 5,726 option placements, 489.47 synchronized batch seconds and 26.90 load seconds. The separate branch test added 2,910 tokens, ten placements, 2.00 batch seconds and 17.09 load seconds. GPU figures exclude fetching, prompt preparation, author time and external query costs. The CPU selection benchmark reports a median over seven runs on prebuilt predictions, 62 episodes per method. It shares operations across scoring routes. Comparing numbers is hardware-specific.

## Audit trail

[Initial plan](https://github.com/cyb2oo2/verisec-forge/commit/38abeba) → [panels](https://github.com/cyb2oo2/verisec-forge/commit/9ce9186) → [execution commitment](https://github.com/cyb2oo2/verisec-forge/commit/e73fa75) → [policies](https://github.com/cyb2oo2/verisec-forge/commit/d6b4fb0) → [memory adjustment](https://github.com/cyb2oo2/verisec-forge/commit/e3be26c) → [score and feedback design](https://github.com/cyb2oo2/verisec-forge/commit/445affe) → [sealed decisions](https://github.com/cyb2oo2/verisec-forge/commit/8cd728d) → [intent review](https://github.com/cyb2oo2/verisec-forge/commit/a5af279) → [main outcomes](https://github.com/cyb2oo2/verisec-forge/commit/cfda597) → [post-hoc reference and stress design](https://github.com/cyb2oo2/verisec-forge/commit/f43d52b). This records local chronology, not externally timestamped preregistration. No independent human labelers were available.
