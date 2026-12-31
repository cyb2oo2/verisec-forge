# verisec

[![CI](https://github.com/cyb2oo2/verisec-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/cyb2oo2/verisec-forge/actions/workflows/ci.yml)

**When does a code change matter, and which tests should run?**

[中文报告与审稿](verisec/impact/README.md) · [English](verisec/impact/ENGLISH.md) · [Replay](verisec/impact/explore.html) · [Tables](verisec/impact/TABLES.md) · [Sources](verisec/impact/CASES.md) · [Reproduce](verisec/impact/REPRODUCE.md)

On 30 new Python exercise projects with controlled edits, Qwen2.5-Coder 7B changed 43/120 answers when the return changed and 43/120 when it stayed fixed. Only 2/120 four-call blocks were fully correct. With 4 tests per project it found 101 changed returns against 98.87 expected for an old-program probe. Neither primary claim replicated. Running all of these short functions directly was much cheaper.

## Earlier study · Unused digits and repetition penalties

**Can an unused digit change the answer?**

[中文报告与审稿](verisec/digits/README.md) · [English](verisec/digits/ENGLISH.md) · [Replay](verisec/digits/explore.html) · [Tables](verisec/digits/TABLES.md) · [Sources](verisec/digits/CASES.md) · [Reproduce](verisec/digits/REPRODUCE.md)

On 32 new Python exercise projects, Qwen2.5-Coder 7B accuracy fell from 48.34% to 6.35% when the correct digit replaced an unused constant under the checkpoint’s repetition penalty. Without the penalty it went from 28.61% to 31.45%. Both preregistered cohorts passed. With the penalty off, the model answered both calls correctly on just 50/1,024 input exchanges.

## Earlier study · Reachable intermediate states and decoding sensitivity

**When should a changed variable affect the result?**

[中文报告与审稿](verisec/resume/README.md) · [English](verisec/resume/ENGLISH.md) · [Replay](verisec/resume/explore.html) · [Tables](verisec/resume/TABLES.md) · [Sources](verisec/resume/CASES.md) · [Reproduce](verisec/resume/REPRODUCE.md)

Qwen2.5-Coder 7B changed its answer on 28/128 comparisons requiring a change and on 34/128 requiring stability. Just 1/128 four-call sets was fully correct. Both project cohorts failed the prespecified test. An exploratory paired replay changed only the repetition penalty, altering 869/2,048 answers while leaving the replication criterion unmet.

## Earlier study · Crossed program judgments and execution states

**Can a model judge the result of a call without predicting it correctly?**

[中文报告与审稿](verisec/trace/README.md) · [English](verisec/trace/ENGLISH.md) · [Replay](verisec/trace/explore.html) · [Tables](verisec/trace/TABLES.md) · [Sources](verisec/trace/CASES.md) · [Reproduce](verisec/trace/REPRODUCE.md)

Qwen2.5-Coder 7B got 48/96 direct decisions right and 29/96 open integers right on Python calls from 24 held-out projects. Only 11 calls were right on both. In an exploratory check, 67 pairs of answers contradicted each other, including on an unpadded rerun. The frozen linear probe got 48/96. Supplying the true result raised direct decisions to 96/96. That control asks only for comparison. These are behavior measurements on exercises.

## Earlier study · Answer encoding and source dependence

**Can an answer change when the visible text stays identical?**

[中文报告与审稿](verisec/invariance/README.md) · [English](verisec/invariance/ENGLISH.md) · [Tables](verisec/invariance/TABLES.md) · [Sources](verisec/invariance/CASES.md) · [Reproduce](verisec/invariance/REPRODUCE.md)

Changing only how the same visible answer was tokenized changed 208/252 Qwen2.5-Coder 7B verdicts. On 24 real Go search implementations, the primary reader got 46/96 visible judgments right and 49/96 after exchanging them between bodies. A domain-specific static rule got 72/96. The data support a narrow measurement finding. No software defect rate is inferred.

[Download the decision replay](verisec/invariance/explore.html) or run `python -B -S verisec/invariance/inspect_readout.py --id 018e6ebe4cad7e` to see how the same candidate received two different scores.

## Earlier study · Four-call counterexample search

**Does a test depend on reading this implementation?**

[中文报告与审稿](verisec/seek/README.md) · [English](verisec/seek/ENGLISH.md) · [Tables](verisec/seek/TABLES.md) · [Sources](verisec/seek/CASES.md) · [Reproduce](verisec/seek/REPRODUCE.md)

Qwen2.5-Coder 7B triggered the same 3 of 5 historical discrepancies with source or just the signature. Transferring four-probe sequences across all 17 historical projects preserved those same hits under every assignment. The original constrained reader abstained throughout. Changing the tokenization of identical visible answers changed 688 of its 696 citation choices. Twelve separate snapshots were first executed after a public prediction commit. Future repairs remain unconfirmed.

Open the [offline explorer](verisec/seek/explore.html) locally or run `python -B -S verisec/seek/witness.py --case jpoirier/algorithms` to inspect a test, the observed return and the shortest counterexample.

## Earlier study · Blind contract revision

**Can a model find the failing input before seeing the regression test?**

[中文报告与审稿](verisec/revise/README.md) · [English](verisec/revise/ENGLISH.md) · [Tables](verisec/revise/TABLES.md) · [Historical evidence](verisec/revise/CASES.md) · [Reproduce](verisec/revise/REPRODUCE.md)

On seven historical Go repairs from seven owners, given the failing calls, Qwen2.5-Coder 7B predicted five intended values. Asked to produce its own test and expected value using only parent evidence, it earned zero independently corroborated detections with code available. No generated expression corrected all errors while preserving all stable checks. Four repairs were held out by owner for confirmation.

[Download the offline case explorer](verisec/revise/explore.html) to inspect each answer and change the binding requirement for the same input. Try the [rule checker](verisec/revise/check_rule.py) on your own examples or reproduce two instructive failures.

```sh
python -B -S verisec/revise/verify.py
python -B -S verisec/revise/check_rule.py --case Pluralize
python -B -S verisec/revise/check_rule.py --case Ordinal --history
```

## Earlier study · Active clarification

**Which two examples would you ask for to determine a program's intended behavior?**

[中文报告与审稿](verisec/clarify/README.md) · [English](verisec/clarify/ENGLISH.md) · [Tables](verisec/clarify/TABLES.md) · [Every assertion](verisec/clarify/CASES.md) · [Reproduce](verisec/clarify/REPRODUCE.md)

On 28 historical library changes, greedy information gain resolved 22 added inputs and a 7B question selector resolved 16 when both revisions were in the candidate family. Without the later implementation, only three of 22 changed targets had any correct candidate. The same evidence can settle a question or refute an entire family, depending on which explanations are available.

[Download the interactive experiment](verisec/clarify/explore.html) to spend two questions, compare model choices and remove the later version. The [standalone planner](verisec/clarify/ask.py) also accepts your own JSON forecasts.

```sh
python -B -S verisec/clarify/verify.py
python -B -S verisec/clarify/audit.py
python -B -S verisec/clarify/ask.py --file verisec/clarify/example.json
```

## Previous study · Which failures were identifiable?

**Could the evidence available before a fix have distinguished the wrong answer?**

[中文报告与审稿](verisec/identify/README.md) · [English](verisec/identify/ENGLISH.md) · [Tables](verisec/identify/TABLES.md) · [All projects](verisec/identify/CASES.md) · [Reproduce](verisec/identify/REPRODUCE.md)

For nine historical repairs, both real implementations passed the replayed old checks but differed on a new call. Three pairs could be distinguished using predeclared interpretations of old sources. None of the automatic retrieval and reader combinations produced a supported hit. An earlier user report settled an additional case if accepted as authoritative. A separate color round-trip test found an error shared by both revisions and verified a targeted intervention on a disjoint grid.

[Download the evidence explorer](verisec/identify/explore.html) to remove a source, inspect the surviving implementations and compare the reader decisions.

```sh
python -B -S verisec/identify/verify.py
python -B -S verisec/identify/publish.py --check
python -B -S verisec/identify/witness.py indent-string --only test.js@16
```

## Previous study · Blind intent recovery

**Can a model detect real wrong returns from evidence available before a fix?**

[中文报告与审稿](verisec/intent/README.md) · [English](verisec/intent/ENGLISH.md) · [Tables](verisec/intent/TABLES.md) · [All projects](verisec/intent/CASES.md) · [Reproduce](verisec/intent/REPRODUCE.md)

In 27 new projects, two historical wrong returns passed direct replay with developer assertions. The models added zero verified detections over static methods. One retrieval hit reused the right number from a different scenario. A generated one-day limit flagged a stopped job but also rejected healthy work. Neither survived counterfactual checks. Two eligible failures are insufficient to estimate a population effect.

[Download the offline case explorer](verisec/intent/explore.html) to change the observation time, inspect every proposal and trace each judgment to its source.

```sh
python -B -S verisec/intent/verify.py
python -B -S verisec/intent/publish.py --check
```

## Previous study · Active evidence acquisition

**Can a model find the missing evidence, then use it to flag a wrong return?**

[中文报告与审稿](verisec/acquire/README.md) · [English](verisec/acquire/ENGLISH.md) · [Tables](verisec/acquire/TABLES.md) · [Reproduce](verisec/acquire/REPRODUCE.md) · [Try the evidence checker](verisec/acquire/CHECKER.md)

The acquisition study uses 48 verified assertions or examples from 24 fresh Python projects. With two queries Qwen Coder 7B reached the 50% evidence ceiling, matching static name lookup even when the selector could see neither code nor output. It made 114 justified decisions across 384 controlled deployments. Only 18 of 120 violations were detected with evidence, including zero in the eight-project confirmation split. The profiles are experimental interventions. These rates apply to the benchmark.

Download [the single-file explorer](verisec/acquire/explore.html) to replay any case locally. The standard-library audit works offline.

```sh
python -B -S verisec/acquire/verify.py
python -B -S verisec/acquire/publish.py --check
```

## Previous study · Contract interventions

**Which rule makes this behavior wrong, and when must a model abstain?**

[契约实验与审稿](verisec/contracts/README.md) · [English](verisec/contracts/ENGLISH.md) · [Tables](verisec/contracts/TABLES.md) · [Reproduce](verisec/contracts/REPRODUCE.md) · [Offline inspector](verisec/contracts/explore.html)

The contract study fixes the implementation, calls and returns of 24 real Python library functions. It changes only which behavioral obligations apply, with controls for missing and conflicting evidence. The design was committed before collecting new source. No repair was used. The contracts are experimental scenarios.

Three local models each passed zero of 48 matched sets across two edit orders. The 7B model selected the correct value under opposing standalone rules for 11 of 24 projects. When the task required interpreting multiple sources, it made a definitive judgment on 188 of 192 ambiguous presentations. The [confirmation split](verisec/contracts/TABLES.md) contains eight new projects and no prompt tuning.

```sh
python -B -S verisec/contracts/verify.py
python -B -S verisec/contracts/robust.py
```

## Earlier study · Finding an oracle for a normal return

**When a program returns normally, what evidence justifies calling the result wrong?**

[研究结论与审稿意见](verisec/README.md) · [English overview](verisec/ENGLISH.md) · [Reproduce offline](verisec/REPRODUCE.md) · [All results](verisec/TABLES.md) · [Frozen protocol](verisec/PROTOCOL.md)

The preceding study tests whether language models infer executable properties and metamorphic relations from prior documentation, assertions and callers. It includes ten held-out Python projects, paired historical fixes, controls with missing or mismatched evidence, and an independent check for each reported violation.

Open generation produced one syntactically usable check out of 60 full-evidence attempts. In an exploratory menu test, a 1.5B model caught five of eight silent changes and flagged four of ten repaired versions. Reversing two transformations reduced detection to two of eight. A fixed heuristic matched the original five detections and four false alarms. This small retrospective study gives no evidence of a reliable incremental gain from the language model.

Run the audit with Python 3.11 or later. No GPU, downloads or package installation are required for this step.

```sh
python verisec/verify.py
```

The project is **verisec**. The repository URL and frozen historical materials retain their original identifiers for reproducibility.

## Earlier research · VeriPatch-RR

**Evaluating whether AI security judgments follow the code when its presentation changes.**

verisec studies language-model assessment of paired code candidates. Its central question is whether a model tracks the relevant candidate across changes in order, labels, and presentation, and what an evaluation can legitimately tell us about security reasoning.

**Project scope:** evaluation design, experiment implementation and analysis, measurement and source repair, dataset preparation, and reproducibility tooling. See the [design and implementation record](docs/CONTRIBUTIONS.md).

**Status at that review: measurement validation and source-data repair within the audited scope; a weak-supervision dataset is prepared and awaits baseline training.** The September 7 scientific review, including its subsequent updates, supersedes earlier result narratives. No transferable learned repair or deployment-ready vulnerability detector is established.

## Start here

- [September research review in English](reports/public_review_2026_09_10/REVIEW.md)
- [Full scientific review and update history: Chinese](reports/scientific_review_2026_09_07/REVIEW.md)
- [Version and result status](docs/RESULT_STATUS.md)
- [Design and implementation record](docs/CONTRIBUTIONS.md)
- [Machine-readable aggregate snapshot and source hashes](reports/public_review_2026_09_10/snapshot.json)

The September 2026 review supersedes earlier narratives. This publication synchronizes reviewed measurement and source-repair code, preserves historical machine evidence, and retires obsolete prose. Source datasets, annotation inputs, tokenizer caches, and checkpoints are not bundled; full research reproduction still requires local artifacts.

## What the work contributes

**Controlled evaluation.** Paired candidates, order and label transformations, strict prediction coverage checks, and paired statistical analysis help distinguish model behavior from presentation effects and structural decoding constraints.

**Measurement repair.** Source-linked changed-line visibility, explicit tie/abstention handling, source-aware pair identities, and stratified pair-cluster bootstrap analysis improve measurement validity. Reanalysis uses retained predictions; it is not a new model run.

**Source traceability.** Repairing extraction and function matching across PrimeVul, DeltaSecommits, and PatchEval produced 32 structurally verified function pairs from 27 original cases, with commit, file-hash, and source-line provenance. This establishes source integrity within the checked scope, not correctness of security labels.

**Data preparation.** A PatchEval pilot contains 838 weakly labeled function pairs, represented as 1,676 bidirectional inputs. Splits group connected project, CVE, and lexical near-duplicate relationships; complete inputs pass hash and tokenizer checks without truncation. No new pilot training has run.

## Latest milestones and boundaries

| Workstream | Current evidence | Interpretation |
| --- | --- | --- |
| Measurement reanalysis | 577 of 600 pairs have changed lines fully visible in both split-view directions | Visibility does not establish semantic information equivalence |
| Projected accuracy on those 577 pairs | **58.58% → 62.05%**; 42 fixed / 22 broken; exact McNemar **p=0.01686**; 4 ties per model counted incorrect | Exploratory reanalysis; fails the original five-family threshold of 0.01 |
| Raw repair evaluation | Original repair gate remains failed | Structural projection is separate from learned improvement |
| Source repair | 32 function pairs / 27 cases; 64 bidirectional prompts verified | Multiple functions from one case remain clustered |
| Exploratory AI review | After context review: 13 provisional single-side, 2 both-risk, 17 unclear | AI-authored diagnostics; neither independent human gold nor model accuracy |
| Weak-supervision pilot | 571 train / 134 validation / 133 test pairs | Dataset-provided patch-direction labels; no new training result |

The repair audit contains 200 pairs each from PrimeVul, DeltaSecommits, and PatchEval. Measurements reuse retained predictions; they are not a new confirmatory experiment. See [corrected P0 results](reports/scientific_review_2026_09_07/p0/results.json), [source repair](reports/scientific_review_2026_09_07/p1/source_repair_v3.json), and [pilot settings](docs/TRAINING_DATASET_PILOT.md).

The pilot was prepared from 1,006 candidates: 117 failed input filters and 51 were quarantined through connected components after a 12-pair exploratory AI audit of training examples. The remaining 838 pairs are not individually verified gold. Validation and test retain dataset-provided weak labels.

## Evidence limits

- High benchmark scores and presentation consistency do not by themselves demonstrate security understanding.
- Historical independence and structural-guarantee claims were too strong. A nonsignificant test does not establish independence; antisymmetry alone does not guarantee polarity-invariant, tie-safe decisions.
- Changed-line visibility, syntactic validity, and AI confidence do not prove that a security judgment is correct.
- Known project and lexical-overlap checks do not establish independence from foundation-model pretraining or exclude all semantic clones.
- Local artifact verification does not establish fresh-clone training reproducibility. Research data, annotation inputs, and weights are not all included in this checkout.

## Run a small offline example

Requires **Python 3.11+**; CI uses Python 3.11 on Windows and Ubuntu. Installation needs internet unless dependencies are cached. The example itself needs **no model, GPU, credentials, or paid API**.

```bash
git clone https://github.com/cyb2oo2/verisec-forge.git
cd verisec-forge
python -m venv .venv
```

Activate with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on Linux/macOS, then:

```bash
python -m pip install -e .
python scripts/run_offline_demo.py --output outputs/offline-demo
```

For the full regression suite, additionally install the test dependencies (including CPU tensor operations, but no model weights):

```bash
python -m pip install torch --index-url https://download.pytorch.org/whl/cpu
python -m pip install -e ".[dev,source-audit]"
python -m pytest -q
python scripts/build_reproducibility_bundle.py --manifest reproducibility/veripatch_external_smoke_manifest.json --check-only
```

Expected demo output: `status: ok`, `mode: MOCK_ONLY`, and paths to `predictions.jsonl` and `evaluation.json`. A constant-A fixture exercises the bundled smoke inputs and reporting. Its scores describe that fixture, **not an AI model**. Unfilled prediction templates are intentionally rejected; see the [adapter contract](docs/VERIPATCH_RR_EXTERNAL_ADAPTER.md).

Core dependencies are FastAPI, Pydantic, and Uvicorn. Full verification adds pytest, NumPy, PyTorch, datasets utilities, an HTTP test client, and pinned tree-sitter parsers. Model-training tooling is optional and declared in [pyproject.toml](pyproject.toml). Research runs need separately acquired data and model/tokenizer weights; hosted inference may incur API charges. The quick start performs neither training nor hosted inference.

See the [CI testing strategy](docs/CI_TESTING_STRATEGY.md) and [reproduction guide](REPRODUCIBILITY.md) for verification scope. Software checks do not certify model quality or label correctness.

## Implementation map

| Component | Entry point |
| --- | --- |
| Source-line accounting | [relational_runtime.py](src/vrf/relational_runtime.py) |
| Prediction identity and coverage | [prediction_validation.py](src/vrf/prediction_validation.py) |
| Relational statistics | [relational_evaluation.py](src/vrf/relational_evaluation.py) |
| Source extraction and integrity | [source_integrity.py](src/vrf/source_integrity.py) |
| Grouped weak-supervision data | [training_dataset.py](src/vrf/training_dataset.py) |
| Current evidence index | [RESULTS_INDEX.md](reports/RESULTS_INDEX.md) |

## Version status

Package version: **0.1.0**. [Result status](docs/RESULT_STATUS.md) separates current checks, exploratory findings, unsupported interpretations, and planned work. The [cleanup manifest](reports/scientific_review_2026_09_07/cleanup_manifest.json) records retired prose and hashes; historical machine evidence remains intact. Old `ok` flags certify only the original checks, not the current scientific interpretation.

## Next research step

Use the prepared data for a bounded baseline pilot and assess agreement with weak labels and candidate-order consistency. Stronger claims require better security-label evidence and comparisons that separate candidate identity tracking, semantic judgment, and structural decoding effects.

For exact measurements, corrected interpretations, and the chronology of decisions, read the [current review](reports/public_review_2026_09_10/REVIEW.md).
