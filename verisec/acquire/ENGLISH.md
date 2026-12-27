# verisec | Finding evidence and using it

**The 7B selector acquired sufficient evidence as often as the optimal policy. Its reader missed every violation in the eight-project confirmation set.** A short static name lookup matched acquisition. Removing code, inputs and the recorded output from the selector left the 7B acquisition endpoint unchanged.

[Chinese report](README.md) · [Appendix and source index](TABLES.md) · [Pre-source plan](PLAN.md) · [Endpoints](ENDPOINTS.md) · [Reproduce](REPRODUCE.md) · [Offline explorer](explore.html)

## What is real

Two distinct literal calls and expected results per project come from 24 fresh Python package snapshots. The reviewed extracts matched 26 published doc examples and 22 test assertions. Select one fixed execution per project. Set up two hypothetical deployment policies, each requiring one of the two scalar values for this call. A register activates none, either or both. This gives 16 equally weighted deployments per project. All observed executions were correct under their original examples. Violations are counterfactual. No changes or fixes were used as labels.

The analyst selected small deterministic examples and supplied the navigation headings. No independent human adjudication. Known aliases were excluded, with no guarantee against shared upstream code or training contamination. The splits had 16 and eight projects. Inference covered both splits before scoring. Projects are the uncertainty unit. Repeated worlds and letter rotations are dependent. The exact same policy structure across all projects limits the substantive meaning of a project-level confidence interval.

## Two purchases per deployment

One credit opens the register, reads one exact policy, or repeats the already recorded deterministic execution. The selector sees the implementation and the observation. A separate reader sees the observation and only the purchased evidence. To authorize a verdict, all worlds consistent with what was read must agree. Proof of incompatible policies requires an observed conflict. Otherwise withhold judgment on insufficient evidence. See [the independent checker](receipt.py).

|Method|Evidence authorizes a decisive verdict|Supported correct verdicts with own reader|
|---|---:|---:|
|Exact random expectation|8.3%|—|
|Best fixed pair|25.0%|—|
|Static lookup, greedy information gain, or optimal planning|50.0%|192/384 with exact comparison|
|Qwen Coder 7B|50.0%|114/384|
|Qwen Coder 1.5B|5.2%|0/384|
|DeepSeek Coder 1.3B|12.5%|14/384|

Q7 gained 25 percentage points over the best fixed pair on each of 24 projects. The pre-specified two-sided sign test gives p = 1.19e-7. The project bootstrap is degenerate at +25 pp. This says little about open-ended evidence selection. A visible-text routine matched it. Changing profile names or masking the trace for the selector left its certified coverage at 50%. The static and 7B routes with the same reader both made 114 justified correct commitments. On a distinct navigation probe using two actual upstream examples, Q7 picked 42/48 topics correctly and switched both ways in 18/24 projects. A weak lexical baseline achieved 27/48 and 3/24. The headings were analyst-authored.

Of 240 determinate deployments, 48 lacked a certificate after the two purchases. The 7B reader failed on 78 of the 192 remaining cases. It recognized all 96 supported matches and only 18/96 supported violations. On the 78 others it deferred 56 times and said compliant 22 times. It detected 18/64 supported violations in the main set and 0/32 in confirmation. These 32 observations correspond to 16 distinct prompts from eight projects. The other unread record is immaterial. Across all deployments it missed 99/120 violations counting raw guesses, including deferrals. Three of its 21 apparent hits lacked support. No false alerts on 120 compliant deployments, yet it made 34/144 commitments on intrinsically ambiguous cases. With all three informative records, it correctly identified 0/48 conflicts.

Giving unsupported or wrong commitments loss 1 and deferral on a determinate case loss 0.25 puts the 7B route at 0.2760, always defer at 0.1563 and an exact static policy at 0.0313. This operational preference depends on the specified losses. In the optional stop test Q7 stopped on all 24 empty registers and never when both profiles were active and only one purchase remained. Under a hard cap of two the static route can stop in both of those situations, maintaining 50% with 1.5 queries on average. With a pooled mean of two and a maximum of three, reading all active profiles permits complete identification, including correct deferrals. See the separate [budget analysis](BUDGET.md) and [counts](budget.json).

## After seeing the primary outcome

The [readout diagnostic](READOUT.md) uses 96 distinct single-active panels. Q7 identified 9/48 mismatches in the original four-way interface, 33/48 after re-ranking the original two decisive scores, 41/48 after actually removing the deferral choices, and 48/48 on a standalone literal comparison. It recognized all 48 matches across these views. One tie occurs in each binary contractual comparison. In the forced binary condition Q1 always reported a violation and DeepSeek always reported compliance. These contrasts change the interface or task. They do not identify an internal mechanism.

In [retrospective recombination](gated.json), a deterministic register check permits binary decisions only when exactly one policy is active, otherwise deferring. This yields 82/120 supported detections for Q7 with zero false alerts on the 120 compliant cases. Exact comparison on the same evidence yields 96/120 and no false alerts. Changing the interface is not a demonstrated general remedy. The diagnostic was designed after the confirmation split was opened.

## Takeaway and review

A model might help locate an assertion from an informal topic. The present test supplies exact statements and a closed list of sources. A parser can do the decision job cheaply and reliably under these assumptions. The useful open question is whether models can recover trustworthy scope and executable requirements from naturally versioned text, assertions and real callers with the implementation output hidden. Test that on independently adjudicated new projects before trusting model-originated claims.

Self-review on a ten-point scale gives source sampling 5, measurement 5, primary confirmation 5, and post-hoc diagnosis 4. Overall weak reject, 5/10. The strongest contribution is a replayable separation of acquisition, use and abstention. Stronger general claims would require other evidence structures, human validation and real deployment outcomes. [Full counts, costs and failure tables](TABLES.md) include the substantial tie sensitivity of the smaller checkpoints. No frontier-scale systems were evaluated.
