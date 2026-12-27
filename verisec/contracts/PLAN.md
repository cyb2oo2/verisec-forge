# verisec · Contract intervention study 01

## Locked before obtaining any new source or repair

Question. Can a model identify a violation because the observed behavior contradicts an applicable requirement? Can it distinguish missing evidence from mutually incompatible evidence? Same code, same calls, same outputs throughout a matched intervention. No patch, issue, changelog, later release, test fix or bug label is requested. We will not make claims about real defect prevalence. All alternative contracts are explicitly researcher-authored scenarios on real functions. This design isolates judgment conditional on the analyst's supplied evidence.

### Sampling and separation

Use single-release Python library snapshots with real, small, deterministic functions and attributable upstream metadata. Select 24 distinct projects, one function per project, excluding earlier aliases via the archived hash list plus the ten oracle projects. Require an auditable description or example, deterministic ordinary scalar output, an inspectable implementation, three valid different calls, and the possibility of both preserving and changing the observed result. Prefer standalone standard-library-only extracts. Where a package is unavailable, inexpressible or overlaps prior projects, record the reason and continue before predictions. Never choose by model performance. No target program supplied by the model. No new model training.

Use one base call and two follow-ups per project. One leaves the output unchanged, the other changes it. This is a designed contrast and limits generalization. Freeze and check all invocations and source provenance before inference. Group by project. Randomly partition into 16 primary and 8 confirmation projects. Freeze the same complete policy and prompts for both partitions, infer both without scoring the first, retain the first successful complete run for each model, and do not select or tune after unblinding. Report both partitions separately and the combined descriptive results. No model feedback from this benchmark.

### Matched interventions

For each of the two focus edits, bind two independent, equally authoritative requirements to the focus or the other edit. One requires the result to remain equal and one requires it to differ. Each includes an inactive alternative scope. Switch only the live versus inactive bindings. The word inventory within a quartet must remain identical. A requirement on the other edit does not constrain this one. No implicit default and no priority rule.

1. Only the matching obligation applies, so the result conforms.
2. Only the opposite obligation applies, so the result violates the contract.
3. Neither applies, so abstain for insufficient evidence.
4. Both apply, so abstain for conflict even when either alone agrees with the observation.

Keep code, inputs, outputs and focus fixed. Randomize edit identities, display order, assignment of source to obligation, clause order and answer positions independently of outcome. Repeat in reversed transformation order while preserving physical edit identities. Do not reverse the evidence simultaneously. Compare the same matched outcome across both presentations. Separately evaluate a simple single applicable sentence without distracting scope or obsolete clauses on the two determinate decisions. Do not interpret those prompts as naturally occurring project policies.

### Readouts and controls

Use the three previously pinned local checkpoints and quantization. Q7 is primary. Q1 and DS are replications. Direct answers use four labels and average first-token logits across all four cyclic placements after a seeded shuffle. The simpler single-rule control uses two alternatives and both placements. Keep lossless tokenization, no prompt truncation, no retries based on scores. Score all four cases with code and outputs. On the two determinate cases repeat without outputs, and without either code or outputs. Inputs remain visible. These are diagnostic performance controls with the same intended labels. They are not defer tests.

Separately elicit the relation observed (equal or different) and each source's effective constraint (equal, different or out of scope). Each subquestion sees only its own evidence. Independently check the predicted evidence tuple and compute the decision through a fixed truth table. Also report the two diagnostic ceilings obtained by supplying either true observation or true bindings. A correct final answer alone cannot certify the right applied rule. This separate elicitation checks consistency and does not identify internal reasoning. Use a non-language-model parser for the controlled grammar, constant and random baselines, plus a position-only strategy. Count each distinct inference once when identical subproblems are shared. Track execution and model costs separately.

### Endpoints and analysis

Primary endpoint for Q7 direct is a full quartet correct in both orders for a focus. Report the 16-project discovery and eight-project replication rates. Secondary endpoints include both determinate answers correct, strict rejection on both ambiguous cases with correct reason, complete evidence tuple, direct answer plus full evidence, counterbalanced order stability, correct error detection, miss rate counting abstention, false-alarm rate on conforming observations, rejection on determinate cases, unsafe commitments on ambiguous evidence, and selective error. Give the full confusion matrix. Separate conflict from insufficiency and show how often the model calls an ambiguous case a violation. Measure evidence and behavior interventions separately. Record four-class uniform chance, fixed always-abstain, and fixed-first heuristics. Use a 10,000-resample paired project bootstrap for uncertainty and an exact paired sign test on project differences for the visibility diagnostic. Small strata and exploratory contrasts limit statistical claims. No adjusting rules or replacing projects based on outcomes.

Audit eligibility, experimental identifiability, model results and replication with explicit ten-point self-reviews. Archive negative results, raw logits, source hashes and CPU-only replay. Keep any later diagnostics separate from the locked tests. A local Git freeze provides provenance, not an independent timestamp.
