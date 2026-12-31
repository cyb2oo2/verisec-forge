# verisec · Result status

## Conditional changes and test prioritization

[中文报告与审稿](../verisec/impact/README.md) · [English](../verisec/impact/ENGLISH.md) · [Replay](../verisec/impact/explore.html) · [Tables](../verisec/impact/TABLES.md) · [Sources](../verisec/impact/CASES.md) · [Reproduce](../verisec/impact/REPRODUCE.md)

In 120 matched blocks the primary checkpoint had +2.92 percentage points of version alignment advantage. In a separate input pool it gained 1.77 points of precision over an old-only local probe, reversing sign between cohorts. Neither claim passed. These are controlled return changes on short algorithms.

## Earlier study · Unused digits and repetition penalties

[中文报告与审稿](../verisec/digits/README.md) · [English](../verisec/digits/ENGLISH.md) · [Replay](../verisec/digits/explore.html) · [Tables](../verisec/digits/TABLES.md) · [Sources](../verisec/digits/CASES.md) · [Reproduce](../verisec/digits/REPRODUCE.md)

Inserting the correct numeral into an unused tuple caused an additional loss of 41.41 and 48.24 percentage points under a whole-prompt repetition penalty in Qwen2.5-Coder 7B. Both cohorts met the frozen threshold. Two smaller models failed calibration. The two extra localization runs are exploratory.

## Earlier study · Reachable intermediate states and decoding sensitivity

[中文报告与审稿](../verisec/resume/README.md) · [English](../verisec/resume/ENGLISH.md) · [Replay](../verisec/resume/explore.html) · [Tables](../verisec/resume/TABLES.md) · [Sources](../verisec/resume/CASES.md) · [Reproduce](../verisec/resume/REPRODUCE.md)

In two 16-owner cohorts Qwen2.5-Coder 7B had live-minus-dead switch contrasts of +4/64 and −3/64. Both failed the prespecified criterion. Disabling the checkpoint repetition penalty changed 869/2,048 answers. It also changed previous trace results. See the paired replay for both settings.

## Earlier study · Crossed program judgments and execution states

[中文报告与审稿](../verisec/trace/README.md) · [English](../verisec/trace/ENGLISH.md) · [Replay](../verisec/trace/explore.html) · [Tables](../verisec/trace/TABLES.md) · [Sources](../verisec/trace/CASES.md) · [Reproduce](../verisec/trace/REPRODUCE.md)

The primary Qwen2.5-Coder 7B probe got 48/96 on new project owners and algorithm families. The text control and complete candidate scoring both got 49/96. The predeclared evidence threshold failed. The 67/96 conflicting word and integer answers are exploratory. The smaller models failed the verdict calibration gates.

## Earlier study · Answer encoding and source dependence

[中文报告与审稿](../verisec/invariance/README.md) · [English](../verisec/invariance/ENGLISH.md) · [Tables](../verisec/invariance/TABLES.md) · [Sources](../verisec/invariance/CASES.md) · [Reproduce](../verisec/invariance/REPRODUCE.md)

Same-text slash segmentation changed 208 of 252 Q7 decisions. A single-example numerical replay changed 205. Of 90 correct Go judgments under the primary reader, 44 were explicit withheld-body controls. Visible-body accuracy was 46/96 against 49/96 with exchanged predictions.

## Earlier study · Four-call counterexample search

[中文报告与审稿](../verisec/seek/README.md) · [English](../verisec/seek/ENGLISH.md) · [Tables](../verisec/seek/TABLES.md) · [Sources](../verisec/seek/CASES.md) · [Reproduce](../verisec/seek/REPRODUCE.md)

In a bounded integer sorting study, the source and signature policies hit the same 3/5 historical discrepancies. Only one change had a discriminating new upstream test. Every four-slot donor assignment preserved all three hits. Twelve separate snapshots remain censored for any later confirmed upstream repair.

## Earlier study · Blind contract revision

[中文报告与审稿](../verisec/revise/README.md) · [English](../verisec/revise/ENGLISH.md) · [Tables](../verisec/revise/TABLES.md) · [Historical evidence](../verisec/revise/CASES.md) · [Reproduce](../verisec/revise/REPRODUCE.md)

Seven historical repairs include four confirmation owners. No full contract repair or corroborated autonomous test with source. The 7B primary word channel found three of seven supplied regressions with ten abstentions across fourteen observations. A letter average appeared stronger on known cases but missed every insufficient-evidence control.

## Earlier study · Active clarification

[中文报告与审稿](../verisec/clarify/README.md) · [English](../verisec/clarify/ENGLISH.md) · [Tables](../verisec/clarify/TABLES.md) · [Every assertion](../verisec/clarify/CASES.md) · [Reproduce](../verisec/clarify/REPRODUCE.md)

Among 28 eligible added calls, information gain resolved 22 and Qwen 7B selection resolved 16 with the later implementation available anonymously. With the earlier family only, both resolved just two of 22 changed calls. Both nominated adapters failed wider property checks.

## Which failures were identifiable?

[中文报告与审稿](../verisec/identify/README.md) · [English](../verisec/identify/ENGLISH.md) · [Tables](../verisec/identify/TABLES.md) · [All projects](../verisec/identify/CASES.md) · [Reproduce](../verisec/identify/REPRODUCE.md)

Three of nine historical repairs could be distinguished under direct parent-source constraints. No automatic path produced a supported hit. One earlier external report resolved an additional case. The three direct cases share a repository owner.

## Blind intent recovery

[中文报告与审稿](../verisec/intent/README.md) · [English](../verisec/intent/ENGLISH.md) · [Tables](../verisec/intent/TABLES.md) · [All projects](../verisec/intent/CASES.md) · [Reproduce](../verisec/intent/REPRODUCE.md)

Twenty-seven new projects yielded two direct normal-return regressions. There were no additional model detections. A retrieval hit did not survive time changes and a generated upper bound rejected valid work. The sample is too small to infer comparative effectiveness.

## Active evidence acquisition

[Active acquisition](../verisec/acquire/ENGLISH.md) · [Tables](../verisec/acquire/TABLES.md) · [Reproduction](../verisec/acquire/REPRODUCE.md)

Compare evidence selection against exact random, nonadaptive, static and optimal routes. The study uses 24 held-out projects and controlled requirements. Results do not estimate the prevalence of defects.

## Contract interventions

[Contract interventions](../verisec/contracts/ENGLISH.md) · [Results](../verisec/contracts/TABLES.md) · [Reproduction](../verisec/contracts/REPRODUCE.md)

The contract study keeps the implementation and execution trace fixed. It measures whether verdicts follow applicable evidence across missing, conflicting and counterfactual specifications.

## Previous test-oracle study

Does a model infer a useful test oracle from a project's existing contracts? The [verisec oracle study](../verisec/README.md) pairs historical versions with their repairs and checks evidence under fixed execution budgets. [Reproduce the results](../verisec/REPRODUCE.md).

## Historical status

Updated September 15, 2026. The latest entries of the [scientific review](../reports/scientific_review_2026_09_07/REVIEW.md) take precedence over its older chronological entries.

| Status | Evidence | Interpretation |
| --- | --- | --- |
| Current, scope-bounded | Changed lines visible in 577/600 split-view pairs | Source-line accounting, not semantic sufficiency |
| Current, scope-bounded | 32 repaired function pairs / 27 cases | Locally verified source mappings, not security-label gold |
| Current preparation | 838 weakly labeled pairs, split 571/134/133 | Prepared data; no new pilot training outcome |
| Exploratory | Projected split-view accuracy 58.58% → 62.05%, p=0.01686 | Retained-prediction reanalysis; fails original 0.01 threshold |
| Exploratory | Raw-repair residual 0.00835, 95% interval [0.00116, 0.01536] | Post hoc stratified diagnostic, not independence or learned repair |
| Exploratory | AI ledger: 13 single-side / 2 both / 17 unclear | Mixed-context provisional judgments, not gold or model accuracy |
| Failed / unsupported | Original raw repair gate | No transferable learned repair established |
| Superseded interpretation | Historical headline scores, independence claims, unconditional structural guarantees | Do not establish security understanding, content blindness, or tie-safe polarity invariance |
| Planned | New weak-supervision training pilot | Not run; no performance claim |

[P0 results](../reports/scientific_review_2026_09_07/p0/results.json) preserve corrected measurements. The [original audit](../reports/scientific_review_2026_09_07/audit_results.json) is a historical snapshot, including failures later diagnosed; a stored failure is not necessarily a currently failing software test. The [evidence inventory](../reports/evidence_inventory.json) binds retained files to hashes. The [cleanup manifest](../reports/scientific_review_2026_09_07/cleanup_manifest.json) records retired prose; Git preserves old versions.

Package version remains 0.1.0. Passing CI checks software integration and regression behavior, not historical model quality, label correctness, or fresh-clone training reproducibility. The homepage update does not revoke previous stopping decisions.
