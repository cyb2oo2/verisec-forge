# Do counterexamples depend on reading the target implementation?

[Full Chinese analysis](README.md) · [All subsets and costs](TABLES.md) · [Attribution and witnesses](CASES.md) · [Reproduction](REPRODUCE.md) · [Interactive replay](explore.html)

Under a four-call budget, Qwen2.5-Coder 7B with full source triggered the same three of five historical contract discrepancies as its signature-only control. An exploratory intervention gave each faulty target a probe sequence generated for one of the 17 historical owners. All 742,560 assignments without replacement hit exactly the same three targets. A test can be useful even when reading a particular body offers no measurable gain.

## Design

We narrowed the task to isolate search from intent recovery. Check a nondecreasing permutation of an integer slice with length 2–5 and values in {0,1,2}. The study supplied both requirements. The auditor enumerated all 360 inputs. All observed violations were order errors. Even a reader that always cites both requirements can earn evidence credit under this protocol.

Two purposively sampled lists include 311 Go repositories. Of 257 historical candidates, 45 yielded 123 function changes. Another 54 were reserved for snapshots by owner hash. The [plan](PLAN.md), [frame](FRAME.md), [scoring](PROTOCOL.md) and predictions were committed in stages. One owner per target, no exact normalized body repeats, no constructed mutants. We prioritized explicit repair messages and smaller failure sets. The investigator knew historical outcomes. Identifiers, later sources, true output and later tests were unavailable to proposal generation. Pretraining overlap and semantic clones remain possible.

The historical analysis contains three changes described as repairs, two inferred from behavior and twelve controls with edited bodies and no discrepancies in this domain. The primary split contains one explicit fix and one inferred change. Confirmation has two explicit and one inferred. Both have six controls. A stricter post hoc replay of the authors' old and new Test functions on both versions supported only one newly discriminating test, for InsertionSort in the primary group. Q7 missed it. The boundary selector hit it on the second call. There are no equally strict confirmation examples.

The 12 additional targets were first executed after the [public seal](SEAL.md). An independently reconstructed source packet reproduced all 2,324 prompts. Instrumented runs in duplicate and uninstrumented individual Go executables agreed on 45 revisions × 360 inputs. One held-out unit lacked package storage in our extraction and remains excluded. An additional replay restoring the upstream declarations had zero disagreements in either order. The two discrepancies among the 11 supported snapshots were both insertion sorts. One is behaviorally identical on this domain to a historical case. Boundary and static probes each found both at the first step. Q7 needed two steps. No support for prospective fix prediction follows from the approximately five-minute [observation](followup.json). All twelve remain censored.

## Primary results

Poised to stop at first failure, each policy receives the earlier probes under the assumption that they passed. Passing determines a unique result. We precomputed this branch only. A repeated probe wastes a slot. No method can use later probes to rescue an incomplete report on its first hit. A report requires an exact intended result and a citation covering a violated requirement.

| Policy | Historical hits at budgets 1 to 4 | Explicit fixes hit / 3 | Reports / 5 | Raw false alarms / 12 |
|---|---|---:|---:|---:|
| Q7 code | 2, 3, 3, 3 | 1 | 0 | 0 |
| Q7 signature | 2, 3, 3, 3 | 1 | 0 | 0 |
| Q7 scrambled | 1, 2, 2, 2 | 0 | 0 | 0 |
| Qwen 1.5B code | 1, 1, 1, 1 | 0 | 0 | 0 |
| DeepSeek-Coder 1.3B code | 2, 2, 2, 2 | 1 | 0 | 11 |
| Seeded random | 1, 3, 4, 4 | 2 | 0 | 0 |
| Boundary | 1, 3, 3, 4 | 2 | 0 | 0 |
| Static diversity | 2, 2, 2, 2 | 0 | 0 | 0 |
| Exact uniform expectation | 1.708, 2.629, 3.172, 3.523 | — | — | — |

Fixed policies require no model for selection. Their report and raw alarm columns use Q7 as the matched reader. Q7 found one historical trigger beyond their realized union, lost two and contributed zero additional complete reports. Every historical Q7 probe sequence triggered the unique extra case, HeapSort. Reassigning sequences at budget two gave a mean of 2.706 hits against 3 observed. The assignment count is a finite sensitivity calculation over the same owners. It does not increase the sample size.

Both Qwen models abstained throughout the original constrained task. Zero false alarms in that channel are vacuous. A deterministic checker has zero verified false positives by definition on this domain. A separate natural JSON attempt by Q7 produced two reports, both inferred cases. Separately, Q7 generated a pure Python expression passing six calibration checks on 15/17 historical targets, increasing to 17/17 after one feedback opportunity. All final expressions were faithful here and could validate three selected triggers. Built-in `sorted` was allowed, and the calibration examples were supplied by us. No extra channel contributes to the four-slot result.

## Secondary readout audit

We noticed a tokenization problem after scoring. With the same visible text and exact frozen x and y, Qwen's tokenizer encodes slash plus letter as one token. The primary grammar had separated them. A [paired forward pass](READOUT.md) changed 688/696 Q7 and 696/696 Q1 choices when canonical tokens replaced the split. The DeepSeek identity control changed 0/696. Rebatching alone produced 27 differences for DeepSeek relative to the original generation. Full code Q7 changed 113/116 answers, with 107 broad citations of both clauses, six order citations and three abstentions. The alternative readout yielded 3/5 reports with code and 3/5 with signatures. None of the three full-code reports singled out the exact violated clause. Raw false alarms rose to 5/12. No input or primary score changed.

All six lanes per model charged 116 submissions and 1,508 decoder positions each with matched per-round padded widths. Fixed selectors forced the chosen input prefix. Three NF4 model runs on a single RTX 4070 Ti took 368.65 s including loading, rule and JSON diagnostics. The paired audit added 105.38 s. Standalone selection by all non-neural baselines took about 0.071 s with shared caching. These are batch costs. Actual full-code Q7 calls after deduplication and stopping were 40 for 60 charged historical slots.

**Internal review 4/10, Reject.** The result demonstrates a measurement failure and a transferable generic testing pattern within a narrow domain. It cannot establish general code reasoning, size effects or operational defect rates. A future test should commit the reassignment experiment before inference, use diverse contracts and failure sets, test canonical tokenization, and reserve independently discriminating regression tests in confirmation.
