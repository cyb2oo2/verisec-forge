# How much of a code judgment comes from the answer interface?

[中文分析](README.md) · [All counts and costs](TABLES.md) · [Original sources](CASES.md) · [Protocol](PROTOCOL.md) · [Reproduction](REPRODUCE.md) · [Offline replay](explore.html)

**Identical visible answers gave different decisions on 208 of 252 Qwen2.5-Coder 7B judgments.** Relative to splitting a slash from its label, the tokenizer's default spelling corrected 86 errors, introduced 72 and switched between two errors 50 times. Accuracy moved from 107 to 121. The difference in total accuracy hides the much larger number of changes.

**On visible Go functions, the prespecified Q7 reader was right 46/96 times.** Moving each judgment to a different implementation with an opposite return on the same question produced 49/96. A domain-specific static rule achieved 72/96. The experiment provides no stable evidence of a positive implementation-specific gain in the primary comparison.

## Evidence and temporal order

The [previous observation](../seek/READOUT.md) was post hoc. We used new tasks and a new source frame. Before inference we [published](https://github.com/cyb2oo2/verisec-forge/commit/86d4b9e4c003dae0f33249bc0a29fe2b6f4c7350) the fixed questions as hashes, targets, exact labels, models, token scoring and outcome measures. Investigators knew the returns when selecting contrasting pairs. The model was given a candidate index to judge, no actual returns, repository IDs or paired answer keys.

The first 115 repositories were dominated by one source pattern. We expanded the sampling frame before execution and before inference. Across 320 Go repositories, 166 declarations from 92 owners survived parsing. For each candidate we attempted all 252 sorted lists and repeated-key queries in a bounded domain. Independently compile the original declaration and a comment-stripped function with standardized name, arguments and argument order. Reverse the second input order and require identical valid indices. Of 166 candidates, 141 met these criteria. Sixteen did not satisfy the index predicate, five failed at runtime, three failed to compile and one timed out. Candidates can serve other purposes.

Twelve disjoint owner pairs with high disagreement were selected by the fixed rule. The 24 selected declarations had eight distinct response vectors. Seven pairs represented first versus last occurrence. Independent restoration reproduced 12,096 original and normalized Go calls. Some upstream tasks may assume distinct keys. Only actual behavior on the studied inputs is at issue. There are no defect labels or prevalence claims.

Each block contains YES, NO and UNKNOWN. There are 36 explicit verdict copying questions, 72 finite list validation questions with missing elements and three kinds of errors, and 144 Go judgments. For each of two calls per pair, both observed indices are used as claims. Two bodies give opposite answers to a claim. The third view explicitly withholds the body and calls for abstention.

## What changes with segmentation?

The answer starts with a fixed 37. The same prompt permits slash, hash or space. For each separator and label, compare two token paths spelling the same text. Score the conditional log probability of the complete suffix, summing log probabilities for the two-token path. No stop symbol or length correction. Lower terminal token ID wins a tie. These are scores for specified sequences, not a marginal probability over all possible tokenizations. Separately evaluate six A/B/C label assignments, the Y/N/? mapping and unconstrained generation.

| Model | Slash flips in 252 | Flips without ties | Single-example replication | Hash flips | Space flips |
|---|---:|---:|---:|---:|---:|
| Qwen2.5-Coder 7B | 208 | 203/247 | 205 | 0 | 67 |
| Qwen2.5-Coder 1.5B | 228 | 209/233 | 228 | 0 | 39 |
| DeepSeek-Coder 1.3B | 0 | 0/212 | 0 | 0 | 4 |

All three have identical paths with hash. DeepSeek also has identical paths with slash. The primary identity controls share scores by construction. An additional [unpadded numerical replay](numerics.json) used separate prefix evaluations on one prompt at a time. At least one answer moved relative to the batch on 5, 15 and 22 cases respectively. Both DeepSeek slash paths moved together.

Q7 changed 12/36 literal judgments, 72/72 list judgments and 124/144 Go judgments. Literal accuracy rose from 24 to 36. On Go questions accuracy fell from 59 to 48. The default slash spelling yielded YES on every Go item. Changing visible separators changed at least one Q7 verdict in 131/144 Go judgments. Reassigning A/B/C labels under hash changed the semantic decision at least once in 141/144. These visible interventions have a different interpretation from same-text token changes.

The strict free channel accepted only 12/252 Q7 responses, all on literal copying. The other two models had zero accepted records. Invalid output is a miss under the registered interface. It cannot be used to measure unconstrained language ability. In item `018e6ebe4cad7e` the reference said NO, the split readout chose UNKNOWN, the default chose NO and free generation returned `37/NO`, semantically meaningful but outside the prescribed single-label grammar.

## Can the reader distinguish real implementations?

The primary reader averages six conditional probability vectors after reversing the A/B/C mapping with hash. It costs six prompts. Of Q7's 90 correct Go judgments, 44 concern explicitly withheld code. Across visible bodies, 20/48 true claims were accepted, 26/48 false claims rejected and 22/48 false claims accepted. The model got both directions correct in 8/48 contrasts, both wrong in the opposite direction in 10/48. A descriptive two-sided sign flip across 12 owner pairs gave 0.8125. A single A/B/C mapping favored the matched bodies 54 to 42, with tail 0.0625. Selecting that mapping on these results would bias the comparison.

The hand-written bounds heuristic, specified after source review but before model calls, achieved 72/96 and 26/48 correct contrasts. Always choosing YES and two source-free position rules each achieved 48/96 and zero complete contrasts. A stronger abstention rule requiring agreement across separators refused 84/96 Q7 visible cases. Q1's primary reader abstained on every Go judgment. DeepSeek achieved 46/96 visible and zero complete contrasts.

A single RTX 4070 Ti ran NF4 weights and BF16 arithmetic. Each model scored 5,292 forced records and 252 free generations. Total primary time was 430.28 seconds with setup, plus 119.60 seconds for numerical replication. Approach costs are unequal. The [tokenizer checker](inspect_readout.py) can flag potentially different encodings before a model is loaded.

**Internal assessment 5/10, Reject.** The narrow claim about the sensitivity of a constrained decision interface is supported. The answer prefix is unusual, the ablation explicitly signals missing evidence, and semantic diversity and model coverage are small. The intervention tests a complete measurement pipeline. It cannot establish a general inability to understand programs. A next study should first validate a plain-word interface without numeric scaffolding on independent tasks, then test behavior and execution traces under counterfactual body exchange.
