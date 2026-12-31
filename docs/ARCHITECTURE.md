# verisec · Architecture

## Conditional changes and test prioritization

[中文报告与审稿](../verisec/impact/README.md) · [English](../verisec/impact/ENGLISH.md) · [Replay](../verisec/impact/explore.html) · [Tables](../verisec/impact/TABLES.md) · [Sources](../verisec/impact/CASES.md) · [Reproduce](../verisec/impact/REPRODUCE.md)

Two operator tokens trade places at fixed input. A matched permutation gives the same original return and a different sensitivity to that same edit. Compare exact answers and independent constrained test selection. An instrumented original run measures whether the alternate primitive changes a local value without propagating it.

## Earlier study · Unused digits and repetition penalties

[中文报告与审稿](../verisec/digits/README.md) · [English](../verisec/digits/ENGLISH.md) · [Replay](../verisec/digits/explore.html) · [Tables](../verisec/digits/TABLES.md) · [Sources](../verisec/digits/CASES.md) · [Reproduce](../verisec/digits/REPRODUCE.md)

Cross two independent unused constants with input permutations that change the correct answer. Check exact token edits, preserve the complete token multiset on input exchanges, and store raw digit scores separately from the decoder and final answer. The follow-up isolates penalties on the two inserted digits.

## Earlier study · Reachable intermediate states and decoding sensitivity

[中文报告与审稿](../verisec/resume/README.md) · [English](../verisec/resume/ENGLISH.md) · [Replay](../verisec/resume/explore.html) · [Tables](../verisec/resume/TABLES.md) · [Sources](../verisec/resume/CASES.md) · [Reproduce](../verisec/resume/REPRODUCE.md)

A scalar checkpoint has two reachable settings. Execute both in two permutations of the final inputs. Compare meaningful writes, dead assignments, unreachable branches, natural runs and unrolled continuations. Independent line events check that the remaining locals match the donor history. Model answers are graded separately from these executions.

## Earlier study · Crossed program judgments and execution states

[中文报告与审稿](../verisec/trace/README.md) · [English](../verisec/trace/ENGLISH.md) · [Replay](../verisec/trace/explore.html) · [Tables](../verisec/trace/TABLES.md) · [Sources](../verisec/trace/CASES.md) · [Reproduce](../verisec/trace/REPRODUCE.md)

Cross two pinned Python functions with two permutations of one array. Keep a fixed claim. Verify raw statements and standardized functions against bounded specifications and check loop observations independently. Compare ordinary generation, complete candidate probabilities, open state questions and a linear readout fitted on six other algorithm families. The language model stays frozen.

## Earlier study · Answer encoding and source dependence

[中文报告与审稿](../verisec/invariance/README.md) · [English](../verisec/invariance/ENGLISH.md) · [Tables](../verisec/invariance/TABLES.md) · [Sources](../verisec/invariance/CASES.md) · [Reproduce](../verisec/invariance/REPRODUCE.md)

Paired token paths hold the visible prompt and candidate constant. A separate body exchange holds the search input and claimed return fixed across implementations with opposite judgments. Two independent executable builds check the behavior of each selected function.

## Earlier study · Four-call counterexample search

[中文报告与审稿](../verisec/seek/README.md) · [English](../verisec/seek/ENGLISH.md) · [Tables](../verisec/seek/TABLES.md) · [Sources](../verisec/seek/CASES.md) · [Reproduce](../verisec/seek/REPRODUCE.md)

The proposal model has no execution access. Four contingent probes, forced-input comparators, instrumented and independent native execution, a deterministic proof checker and a separate paired logit replay make it possible to test whether a probe actually depends on the target.

## Earlier study · Blind contract revision

[中文报告与审稿](../verisec/revise/README.md) · [English](../verisec/revise/ENGLISH.md) · [Tables](../verisec/revise/TABLES.md) · [Historical evidence](../verisec/revise/CASES.md) · [Reproduce](../verisec/revise/REPRODUCE.md)

Generate an executable Python expression or a test with an expected value from parent-only evidence. Keep a sealed copy before introducing held-out regression calls. Evaluate with a bounded interpreter and an independent Go driver. Keep the model's direct verdict separate from every programmatic comparison.

## Earlier study · Active clarification

[中文报告与审稿](../verisec/clarify/README.md) · [English](../verisec/clarify/ENGLISH.md) · [Tables](../verisec/clarify/TABLES.md) · [Every assertion](../verisec/clarify/CASES.md) · [Reproduce](../verisec/clarify/REPRODUCE.md)

Separate candidate generation, adaptive query selection and the consistency check. Each answer eliminates contradicted implementations. If none survive, return a refutation and request new explanations. A conditional answer remains subject to counterexamples.

## Which failures were identifiable?

[中文报告与审稿](../verisec/identify/README.md) · [English](../verisec/identify/ENGLISH.md) · [Tables](../verisec/identify/TABLES.md) · [All projects](../verisec/identify/CASES.md) · [Reproduce](../verisec/identify/REPRODUCE.md)

Inventory both source provenance and omitted evidence. Execute competing revisions under the same old tests. Enumerate minimum sets of registered obligations and separate errors in evidence acquisition from reader failures. Keep subsequent reports and property probes separate.

## Blind intent recovery

[中文报告与审稿](../verisec/intent/README.md) · [English](../verisec/intent/ENGLISH.md) · [Tables](../verisec/intent/TABLES.md) · [All projects](../verisec/intent/CASES.md) · [Reproduce](../verisec/intent/REPRODUCE.md)

Separate source selection, blind contract synthesis, anchor checks, historical replay and adjudication. The interpreter never executes generated Python. Only reviewed upstream definitions are loaded during optional source replay. Models cannot query the measured return.

## Active evidence acquisition

[Active acquisition](../verisec/acquire/ENGLISH.md) · [Tables](../verisec/acquire/TABLES.md) · [Reproduction](../verisec/acquire/REPRODUCE.md)

The acquisition study separates the history available to the selector, a reader that sees only purchased records and the recorded execution, and an independent checker for precise claims. A separate evaluator retains all compatible deployments.

## Contract interventions

[Contract interventions](../verisec/contracts/ENGLISH.md) · [Results](../verisec/contracts/TABLES.md) · [Reproduction](../verisec/contracts/REPRODUCE.md)

The contract study keeps the implementation and execution trace fixed. It measures whether verdicts follow applicable evidence across missing, conflicting and counterfactual specifications.

## Previous test-oracle study

The [oracle experiment](../verisec/README.md) separates constraint extraction, generation, target execution, online decisions and paired scoring. Offline replay uses only the Python standard library. [Source map](../verisec/REPRODUCE.md).

## Earlier components

Current research status is defined by the [scientific review](../reports/scientific_review_2026_09_07/REVIEW.md).

| Area | Implementation | Purpose |
| --- | --- | --- |
| Rendering | `src/vrf/relational_benchmark.py`, `src/vrf/nuisance_transfer.py` | Candidates and presentations |
| Runtime | `src/vrf/relational_runtime.py` | Source-bound changed-line visibility; semantic equivalence remains unestablished |
| Evaluation | `src/vrf/relational_evaluation.py`, `src/vrf/repair_evaluation.py` | Metrics and comparisons; review caveats apply |
| Readouts | `src/vrf/readout_classifier.py`, `src/vrf/frozen_readout_control.py` | Readout and representation controls |
| Adapter | `src/vrf/external_adapter.py` | External prediction validation |
| Reproduction | `src/vrf/reproducibility.py` | Manifest and bundle checks |
| Annotation | `src/vrf/pair_annotation.py` | Human annotation workflow |
| Audit | `reports/scientific_review_2026_09_07/audit_existing_artifacts.py` | Existing-artifact reanalysis |

Broader analysis, training and demo code is retained. Its existence does not validate the original conclusions. Old generators can produce historical-format outputs locally; these are not automatically promoted into the current report index.
