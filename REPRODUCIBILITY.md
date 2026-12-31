# Reproducing verisec

## Conditional changes and test prioritization

[中文报告与审稿](verisec/impact/README.md) · [English](verisec/impact/ENGLISH.md) · [Replay](verisec/impact/explore.html) · [Tables](verisec/impact/TABLES.md) · [Sources](verisec/impact/CASES.md) · [Reproduce](verisec/impact/REPRODUCE.md)

Run `python -B -S verisec/impact/verify.py` and `python -B -S verisec/impact/publish.py --check` from the root. Use `python -B -S verisec/impact/budget.py verisec/impact/backtest.jsonl -k 4` for CPU-only policy evaluation. The archive includes all 10,800 main completions and a separate prefill replay.

## Earlier study · Unused digits and repetition penalties

[中文报告与审稿](verisec/digits/README.md) · [English](verisec/digits/ENGLISH.md) · [Replay](verisec/digits/explore.html) · [Tables](verisec/digits/TABLES.md) · [Sources](verisec/digits/CASES.md) · [Reproduce](verisec/digits/REPRODUCE.md)

Run `python -B -S verisec/digits/verify.py` and `python -B -S verisec/digits/publish.py --check` from the root. The archive contains 26,004 generations, first-step digit scores, a separate exploratory intervention, a source reconstruction tool and an external grader.

## Earlier study · Reachable intermediate states and decoding sensitivity

[中文报告与审稿](verisec/resume/README.md) · [English](verisec/resume/ENGLISH.md) · [Replay](verisec/resume/explore.html) · [Tables](verisec/resume/TABLES.md) · [Sources](verisec/resume/CASES.md) · [Reproduce](verisec/resume/REPRODUCE.md)

Run `python -B -S verisec/resume/verify.py` and `python -B -S verisec/resume/publish.py --check` at the root. The archive includes digit scores, calibration, negative controls, a single-prompt rerun and a separate paired decoding audit. The portable adapter can score external responses.

## Earlier study · Crossed program judgments and execution states

[中文报告与审稿](verisec/trace/README.md) · [English](verisec/trace/ENGLISH.md) · [Replay](verisec/trace/explore.html) · [Tables](verisec/trace/TABLES.md) · [Sources](verisec/trace/CASES.md) · [Reproduce](verisec/trace/REPRODUCE.md)

Run `python -B -S verisec/trace/verify.py` and `python -B -S verisec/trace/publish.py --check` from the project root. The optional NumPy refit discards target labels. Source reconstruction and GPU inference are separate. The portable answer grader separates 552 primary chats from 96 interpreter controls.

## Earlier study · Answer encoding and source dependence

[中文报告与审稿](verisec/invariance/README.md) · [English](verisec/invariance/ENGLISH.md) · [Tables](verisec/invariance/TABLES.md) · [Sources](verisec/invariance/CASES.md) · [Reproduce](verisec/invariance/REPRODUCE.md)

Run `python -B -S verisec/invariance/verify.py` for the offline reconstruction and `python -B -S verisec/invariance/publish.py --check` for the tables and interactive artifact. Pinned source restoration and an optional GPU numerical replay are documented separately.

## Earlier study · Four-call counterexample search

[中文报告与审稿](verisec/seek/README.md) · [English](verisec/seek/ENGLISH.md) · [Tables](verisec/seek/TABLES.md) · [Sources](verisec/seek/CASES.md) · [Reproduce](verisec/seek/REPRODUCE.md)

Recompute the predictions ledger and outcome tables offline with `python -B -S verisec/seek/verify.py` and `python -B -S verisec/seek/publish.py --check`. The source replay, individual upstream tests and paired tokenization intervention have separate instructions.

## Earlier study · Blind contract revision

[中文报告与审稿](verisec/revise/README.md) · [English](verisec/revise/ENGLISH.md) · [Tables](verisec/revise/TABLES.md) · [Historical evidence](verisec/revise/CASES.md) · [Reproduce](verisec/revise/REPRODUCE.md)

Run `python -B -S verisec/revise/verify.py` for offline score and integrity checks. The [source replay](verisec/revise/REPRODUCE.md) rebuilds the ten frozen histories and verifies all 3,037 prompt digests.

## Earlier study · Active clarification

[中文报告与审稿](verisec/clarify/README.md) · [English](verisec/clarify/ENGLISH.md) · [Tables](verisec/clarify/TABLES.md) · [Every assertion](verisec/clarify/CASES.md) · [Reproduce](verisec/clarify/REPRODUCE.md)

Run `python -B -S verisec/clarify/verify.py` and `python -B -S verisec/clarify/audit.py`. Additional instructions cover historical source replay, adaptive model runs, the JSON question planner and offline explorer.

## Which failures were identifiable?

[中文报告与审稿](verisec/identify/README.md) · [English](verisec/identify/ENGLISH.md) · [Tables](verisec/identify/TABLES.md) · [All projects](verisec/identify/CASES.md) · [Reproduce](verisec/identify/REPRODUCE.md)

Run `python -B -S verisec/identify/verify.py` and `python -B -S verisec/identify/publish.py --check`. The linked guide covers optional historical replay, prompt reconstruction, GPU runs and both collection incidents.

## Blind intent recovery

[中文报告与审稿](verisec/intent/README.md) · [English](verisec/intent/ENGLISH.md) · [Tables](verisec/intent/TABLES.md) · [All projects](verisec/intent/CASES.md) · [Reproduce](verisec/intent/REPRODUCE.md)

Run `python -B -S verisec/intent/verify.py` and `python -B -S verisec/intent/publish.py --check`. These operate on logged outputs. Separate instructions cover real source reconstruction, original developer tests and GPU runs.

## Active evidence acquisition

[Active acquisition](verisec/acquire/ENGLISH.md) · [Tables](verisec/acquire/TABLES.md) · [Reproduction](verisec/acquire/REPRODUCE.md)

Run `python -B -S verisec/acquire/verify.py` and `python -B -S verisec/acquire/publish.py --check` in a clean checkout. The optional source replay and local GPU procedure are documented separately.

## Contract interventions

[Contract interventions](verisec/contracts/ENGLISH.md) · [Results](verisec/contracts/TABLES.md) · [Reproduction](verisec/contracts/REPRODUCE.md)

The contract study keeps the implementation and execution trace fixed. It measures whether verdicts follow applicable evidence across missing, conflicting and counterfactual specifications.

## Previous test-oracle study

Run `python verisec/verify.py` from the repository root. [Execution, scoring, model snapshots and source verification](verisec/REPRODUCE.md).

## Earlier studies

The evidence inventory preserves the original local byte hashes. Where Git's LF representation differs from the recorded Windows CRLF bytes, `git_blob_sha256` additionally binds the committed representation. Only line-ending-equivalent files receive this second hash; the hygiene check accepts either recorded representation, not arbitrary normalization. This keeps the original evidence and prior Git blobs unchanged across platforms.

The authoritative interpretation is the [scientific review](reports/scientific_review_2026_09_07/REVIEW.md). Historical reports were retired; their JSON/CSV evidence remains at its original path so analysis scripts and source hashes stay usable.

For a fresh clone:

```powershell
python scripts/build_reproducibility_bundle.py --manifest reproducibility/veripatch_external_smoke_manifest.json --check-only
```

For the local research workspace:

```powershell
python reports/scientific_review_2026_09_07/audit_existing_artifacts.py
```

This writes `audit_recheck.json` beside the script, preserving the original `audit_results.json` snapshot. It requires local ignored inputs and predictions, runs no model, and does not download missing artifacts. A completed recheck can contain failed findings; inspect `manifest_check` and `raw_repair_gate`.

The original review checked 45 manifest entries: 44 passed and one mismatched. Cleanup removes retired Markdown outputs from active generated-artifact lists and records their original entries in the cleanup manifest. Expected hashes for retained evidence are unchanged. Subsequent counts differ from the original snapshot.

**Diagnosed mismatch:** the frozen-readout train-cache differs only in line endings. Original bytes recovered from the local historical ZIP match the expected hash. Existing evidence and original expected hashes remain unchanged. The derived manifest validates 43 entries.

Run P0 reanalysis using the repository research environment (requires locally retained source data, predictions, ZIP and tokenizer; no model weights are loaded):

```powershell
.venv/Scripts/python.exe scripts/reanalyze_measurement_p0.py
.venv/Scripts/python.exe scripts/build_reproducibility_bundle.py --manifest reports/scientific_review_2026_09_07/p0/recovered_inputs_manifest.json --check-only
```

Results are written to `reports/scientific_review_2026_09_07/p0/results.json`; corrected runtime metadata goes to ignored `data/processed/p0_measurement_v2/`. These are exploratory reanalyses with explicit tie abstention and stratified null definitions, not replacements for the original audit snapshot.

Existing release metadata describes historical published bundles, not a certification of the cleaned checkout or scientific validity. Local checks do not establish fresh training reproducibility. See [evidence policy](docs/EVIDENCE_HIERARCHY.md).
