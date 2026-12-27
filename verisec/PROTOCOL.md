# verisec / oracle v1 · Locked study design

The unit is an upstream project. The task is to infer a falsifiable output constraint before observing any candidate. This is a retrospective, analyst-selected diagnostic on ten distinct repositories in Nebius SWE-rebench. The analyst saw patches and tests during selection, adapter construction, evidence coding and input design. There is **no** prospective claim, independence from pretraining, or estimate of production incidence. No model is fine-tuned. No changes to model outputs, prompts, thresholds, exclusions or hypotheses after generation. Preserve all failures.

## Stage 1 · Measurement

The source manifest freezes 24 files, ten base commits, both dataset shards, two sets of file hashes and source line coordinates. Prior project aliases are excluded by normalized name. The designer codes short facts grounded only in the base. Missing evidence stays missing. An interface (I) and two available transformations are researcher-provided, informed by the historical task. D, A, C and R denote documentation, old assertions, callers and a companion function. An old assertion can be mistaken. Direct and projected evidence are different. No claim of automatic project mining.

Eight returning changes are cursor offsets, timestamp formatting, negative elapsed time, sentence dispatch, frequency units, filename truncation, result type and zone direction. The last is an interface extension. Dispatch and filename lookup are component proxies. The elapsed clock is fixed. Hour aliases use pandas 2.2.3. Two exception contrasts are memory formatting and timezone conversion. Extract only the hash-pinned units. Verify at least one developer target for each project or label the result as an adapted component check. Do not run generated Python. Handle both int/float and value equality in ground truth. The fixed implementation is a local negative control, never an online oracle. Stable inputs are a second negative stratum. No claim that the whole repository is correct.

**Review before generation, 4/10 (reject).** Real changes and contradictory base evidence improve realism. The researcher curated the cases, input language and extraction boundaries. Ten projects and adapter assumptions do not justify population claims.

## Stage 2 · Hypotheses

Three local NF4 checkpoints, greedy generation, one message per project per condition, at most 112 generated tokens. Full, interface only and cyclically mismatched evidence. No repository, patch, implementation, new assertion, result or reference in the prompt. All arms know exactly the same adapter and transformations. Each completion may propose one free predicate P and one relation M, choosing T1 or T2. No retries, manual repairs or model-selected reranking. An explicit ? differs from a format error. Freeze all completions before drawing a new random 64-bit suite seed. One seed is primary. Seeds +1 through +8 are transfer diagnostics only, on the same ten projects. They do not enlarge the sample size.

## Stage 3 · Independent tests

Every candidate has a fixed six-call slate, two base inputs each with both followups. Each policy consumes this identical vector without repair access. A single physical execution is shared and charged to each policy. No early stopping. Costs are measured separately for target, predicate checking and model generation. Model load is separate. Reusing a hypothesis on two versions is reported separately from charging each evaluation cold. Offline scoring and audit work are excluded from simulated online cost.

* Crash only. No observed crash means no semantic determination.
* Static. Crash plus shape learned deterministically from old anchors. Collapse runs of digits, treat numeric magnitudes and numeric types as one family. Abstain on unknown shape.
* Analyst. Handwritten stronger constraints using specifications, plus crash. The analyst knows the fixes. Report separately as a sensitivity comparison.
* Model. Only the generated checks. Record the first-stage status, every failed input, and all evaluation errors. An invalid line cannot trigger a report. No automatic exception credit.
* Hybrid. Static plus model checks citing an available non-interface source, passing any applicable old examples, no evaluation errors, with violations in both input families. Old single examples do not prove M. An assertion ID is not entailment.

The recorded online verdict is alarm / no observed violation / abstain. Count silent recall on the eight returning changes and separately on the direct subset (cursor, calendar, clock, interval, factor). Also report all ten, including the two exceptions. A report earns credit only when the **same rule** fails on the candidate and passes on the reference at that location and across the full reference slate. Report raw alarms separately. Count every abstention as a miss on a positive. FPR counts any alarm on the ten references over all ten, including abstentions in the denominator. Evidence yield is certified reports divided by all alarms across both versions. Separate this from proof that a citation entails the rule. Report alert coverage, abstentions, Wilson 95% intervals and paired wins/losses. No threshold search. Q7 full vs API and Q7 hybrid vs static are primary. Other comparisons are exploratory. No best-model selection.

Stage reviews use a ten-point conference scale. An interesting failure is publishable evidence only in proportion to how well rival explanations are excluded. No numerical score is an optimization target.
