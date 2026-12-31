# verisec · Task definition

## Conditional changes and test prioritization

[中文报告与审稿](../verisec/impact/README.md) · [English](../verisec/impact/ENGLISH.md) · [Replay](../verisec/impact/explore.html) · [Tables](../verisec/impact/TABLES.md) · [Sources](../verisec/impact/CASES.md) · [Reproduce](../verisec/impact/REPRODUCE.md)

Does a model identify when the same code edit matters for one input and leaves another unchanged? Then, without cherry-picking the change status of each test, can it select four of sixteen inputs that reveal more return differences than inexpensive alternatives? Measure both misses and actual cost.

## Earlier study · Unused digits and repetition penalties

[中文报告与审稿](../verisec/digits/README.md) · [English](../verisec/digits/ENGLISH.md) · [Replay](../verisec/digits/explore.html) · [Tables](../verisec/digits/TABLES.md) · [Sources](../verisec/digits/CASES.md) · [Reproduce](../verisec/digits/REPRODUCE.md)

Does an irrelevant digit affect accuracy because the model reacts to the prompt, because decoding penalizes a repeated token, or both? Contrast prompt visibility under three decoding settings. Hold the token multiset constant when changing the correct answer. This identifies decoder sensitivity on a controlled task.

## Earlier study · Reachable intermediate states and decoding sensitivity

[中文报告与审稿](../verisec/resume/README.md) · [English](../verisec/resume/ENGLISH.md) · [Replay](../verisec/resume/explore.html) · [Tables](../verisec/resume/TABLES.md) · [Sources](../verisec/resume/CASES.md) · [Reproduce](../verisec/resume/REPRODUCE.md)

Can a model anticipate when a reachable state change will survive two more iterations? One tail preserves the effect and the other cancels it. Match number frequencies and add equal-length dead-write controls. Measure correct changes and correct restraint separately from stable but numerically wrong answers.

## Earlier study · Crossed program judgments and execution states

[中文报告与审稿](../verisec/trace/README.md) · [English](../verisec/trace/ENGLISH.md) · [Replay](../verisec/trace/explore.html) · [Tables](../verisec/trace/TABLES.md) · [Sources](../verisec/trace/CASES.md) · [Reproduce](../verisec/trace/REPRODUCE.md)

Does a verdict follow a change in either the algorithm or the array order? Both single-axis rules get exactly half on balanced blocks. Evaluate prediction of the actual return separately from a claim and from comparison when an interpreter supplies the result. The claims concern observed behavior on selected inputs.

## Earlier study · Answer encoding and source dependence

[中文报告与审稿](../verisec/invariance/README.md) · [English](../verisec/invariance/ENGLISH.md) · [Tables](../verisec/invariance/TABLES.md) · [Sources](../verisec/invariance/CASES.md) · [Reproduce](../verisec/invariance/REPRODUCE.md)

How much of a measured judgment survives a change in serialization? Score identical strings under different valid tokenizations. Test whether holding the question fixed and replacing the implementation changes the verdict in the correct direction.

## Earlier study · Four-call counterexample search

[中文报告与审稿](../verisec/seek/README.md) · [English](../verisec/seek/ENGLISH.md) · [Tables](../verisec/seek/TABLES.md) · [Sources](../verisec/seek/CASES.md) · [Reproduce](../verisec/seek/REPRODUCE.md)

Does a test exploit information about its particular implementation? Given the same executable requirement across projects, compare probes from the target with probes from a signature-only policy, unrelated projects and fixed selectors. Score at the first violation and measure the effect of answer tokenization independently.

## Earlier study · Blind contract revision

[中文报告与审稿](../verisec/revise/README.md) · [English](../verisec/revise/ENGLISH.md) · [Tables](../verisec/revise/TABLES.md) · [Historical evidence](../verisec/revise/CASES.md) · [Reproduce](../verisec/revise/REPRODUCE.md)

Does a model propose the triggering input and its expected output before seeing a regression? Can one more parent check refute or improve its rule? A second task supplies the triggering input and measures sensitivity to the observed return and the stated requirement.

## Earlier study · Active clarification

[中文报告与审稿](../verisec/clarify/README.md) · [English](../verisec/clarify/ENGLISH.md) · [Tables](../verisec/clarify/TABLES.md) · [Every assertion](../verisec/clarify/CASES.md) · [Reproduce](../verisec/clarify/REPRODUCE.md)

With two opportunities to ask for the expected behavior on a different input, which questions resolve a hidden target? Evaluate both action selection and the consequences of missing the correct hypothesis.

## Which failures were identifiable?

[中文报告与审稿](../verisec/identify/README.md) · [English](../verisec/identify/ENGLISH.md) · [Tables](../verisec/identify/TABLES.md) · [All projects](../verisec/identify/CASES.md) · [Reproduce](../verisec/identify/REPRODUCE.md)

Given one trigger, which pre-change constraints exclude a real competing implementation? Test the sufficiency of old checks first, then ask what retrieval and the reader can recover under a declared source interpretation.

## Blind intent recovery

[中文报告与审稿](../verisec/intent/README.md) · [English](../verisec/intent/ENGLISH.md) · [Tables](../verisec/intent/TABLES.md) · [All projects](../verisec/intent/CASES.md) · [Reproduce](../verisec/intent/REPRODUCE.md)

Recover a cited input guard and return predicate from historical sources without execution feedback. A discovery requires the same check to reject the original return and accept the correction. Count only distinct defects with supporting evidence and no alarms on within-project stability controls.

## Active evidence acquisition

[Active acquisition](../verisec/acquire/ENGLISH.md) · [Tables](../verisec/acquire/TABLES.md) · [Reproduction](../verisec/acquire/REPRODUCE.md)

Choose two records under a hard budget. Judge only what all deployments consistent with those observations imply. Conflicts and insufficient evidence are distinct reasons to defer.

## Contract interventions

[Contract interventions](../verisec/contracts/ENGLISH.md) · [Results](../verisec/contracts/TABLES.md) · [Reproduction](../verisec/contracts/REPRODUCE.md)

The contract study keeps the implementation and execution trace fixed. It measures whether verdicts follow applicable evidence across missing, conflicting and counterfactual specifications.

## Previous test-oracle study

Does a model infer a useful test oracle from a project's existing contracts? The [verisec oracle study](../verisec/README.md) pairs historical versions with their repairs and checks evidence under fixed execution budgets. [Reproduce the results](../verisec/REPRODUCE.md).

## Previous formulations

The measurement question is candidate identity: given two related code states A and B, which state is riskier? A valid renaming changes the answer label; a valid reversal of diff direction with identities preserved should preserve the candidate answer.

This differs from asking whether a directional patch fixes or introduces a vulnerability. Legal unified diffs use signs, headers and order to identify source and target code. Do not create an inconsistent diff and call the transformation semantics preserving.

Current transformations jointly change direction, order, hunk layout or naming. They support behavioral sensitivity, not isolation of a single token or internal mechanism. Label-only prediction inertia is a binding failure because the correct label must change.

Consistency is necessary but insufficient: choosing the shorter candidate can be perfectly consistent. Future validation must include security-semantic changes and a simple candidate-binding positive control.

Historical datasets force one vulnerable and one secure candidate. Both-safe, both-vulnerable, incomplete fixes and insufficient context need separate evaluation. Changed-line visibility does not establish sufficient security context.

See the [current review](../reports/scientific_review_2026_09_07/REVIEW.md).
