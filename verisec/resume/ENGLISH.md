# Should an intermediate write change the result?

[Chinese report](README.md) · [All tables](TABLES.md) · [Upstream authors and inputs](CASES.md) · [Offline browser](explore.html) · [Reproduction and grading](REPRODUCE.md)

Qwen2.5-Coder 7B Instruct changed its prediction on 28/128 comparisons requiring a change and on 34/128 requiring stability. **Only one of 128 four-call sets was entirely correct.** The predeclared state-use criterion failed in each of two disjoint project cohorts. An exploratory audit then found that changing only the configured repetition penalty changed 869/2,048 answers. That adjustment improved overall 7B accuracy without establishing selective use of the intervened variable.

## What was changed

In [one upstream implementation](https://github.com/qiyuangong/leetcode/blob/a6f3b711afecd57ba6fdced8554af3f9f87cbaac/python/198_House_Robber.py#L30), two different prefixes produce running optima of 4 and 5. The preceding optimum is 3 in both. With two iterations remaining, write either 4 or 5 into the same live scalar. The continuation [1,4] gives 8 or 9 respectively. Reverse the same inputs to [4,1] and the two runs converge to 7. The default 7B model returned 8 in all four calls with prefix [0,3,4]. The [viewer](explore.html) displays each trajectory and answer.

We reserved the previously unacquired 166 owners from the trace source frame and split them before acquisition. Screening yielded 201 syntactic candidates and 143 with eligible contrasts. Select four projects per family per cohort across single-trade profit, maximum subarray sum, maximum non-adjacent sum and maximum contiguous product. Thirty-two owners, normalized syntax shapes and 256 underlying inputs were disjoint across the panel. Inputs from the prior trace study were excluded. [Selection refinements](PROTOCOL.md) occurred before model inference. Cohort B uses different projects and shares the four tasks with A. Prior model exposure is unknown.

Both prefixes reach identical scalar locals except for one variable. Their remaining reads agree. Neither value being written can be the true return. Each project supplies two blocks. Each block crosses two prefixes, two continuations and two settings across three edits. The live edit writes to the chosen variable. The dead edit writes to an unused local. The guard edit is unreachable. All six prompts per fixed call match in token length. There are also four standardized original calls and four explicit unrolled continuations per block. Rebuilt Python declarations matched finite specifications in 200,000 executions. Line-event traces verified all 2,048 displayed runs against their intended histories, including downstream scalar values.

[Public design freeze](https://github.com/cyb2oo2/verisec-forge/commit/dedda941a8d48237c98e3557c46a91526ca146a1) preceded inference. The [forecast commit](https://github.com/cyb2oo2/verisec-forge/commit/14af3d3) was recorded locally before scoring. We evaluated three fixed instruction models at NF4 with BF16 compute. Each independent chat requested only an integer. The primary reader uses greedy generation, at most 12 new tokens and a strict integer parser. A secondary reader chooses the most likely digit before generation processors. All counts include failures.

## Primary estimates

7B passed all 60 calibration items. Qwen 1.5B got 3/20 trivial writes despite perfect arithmetic and copying. DeepSeek-Coder 1.3B produced invalid free responses on all controls. Neither smaller model passed the verdict-independent numerical gates. No broad model ranking is supported.

| Q7 free generation | A /64 | B /64 | Combined /128 |
|---|---:|---:|---:|
| Live change when required | 13 | 15 | 28 |
| Live change when unnecessary | 13 | 21 | 34 |
| Dead change on first tail | 12 | 10 | 22 |
| Dead change on second tail | 16 | 13 | 29 |
| Two correct active numbers | 1 | 3 | 4 |
| Two correct quiet numbers | 18 | 12 | 30 |
| Correct change pattern | 7 | 5 | 12 |
| All four numbers correct | 0 | 1 | 1 |

The missed-change rate was 100/128 and the false-change rate was 34/128. These are errors on behavioral contrasts. There are no defect labels. Subtract the difference in dead-write switch rates between the two tails from the corresponding live difference. This gives +4/64 and −3/64. Two-sided tails over 65,536 owner-level sign flips are 0.574 and 0.531. The sign calculation relies on symmetry. It does not provide a randomized treatment test or prove an exactly zero effect.

The original implementation and a truthful write both yielded 89/256 correct answers. The latter gained and lost 22. Alternate reachable writes scored 78/256. Supplying the scalar locals with only two unrolled iterations scored 73/256. The unrolled condition also changes length and syntax. A privileged rule returning the original result despite every intervention scored 384/512 while missing every required change. Per-call accuracy can conceal complete insensitivity.

## Decoder sensitivity

The separately specified [single-prompt run](STABILITY.md) changed 41 integer predictions among 2,108 chats. It yielded 30/128 necessary switches, 34/128 unnecessary switches and one exact four-call set.

The following [paired audit](DECODING.md) was added **after scoring**. Of the 2,027 default Q7 answers beginning with a digit, 809 differed from the top raw digit. Both Qwen checkpoints set a repetition penalty of 1.1. The observed processor divides positive scores for previously encountered digit tokens by 1.1 and multiplies negative scores by 1.1. Greedy decoding uses processed scores. Replaying 1.1 matched all 6,088 texts across the two Qwen checkpoints and two studies. Run 1.0 in the same batch with the same model and prompts. Each pair has identical first-position raw digit logits.

| Correct token in prompt | 7B at 1.1 | 7B at 1.0 | 1.5B at 1.1 | 1.5B at 1.0 |
|---|---:|---:|---:|---:|
| Present /909 | 145 | 471 | 0 | 176 |
| Absent /1,139 | 522 | 327 | 482 | 212 |
| All /2,048 | 667 | 798 | 482 | 388 |

Presence strata can differ in difficulty. Only within-prompt changes were experimentally controlled. Removing the penalty changed 869 Q7 integers and 1,369 Q1 integers. Q7 recovered 326 and lost 195. Q1 recovered 176 and lost 270. With the penalty off, Q7 still switched on only 25/128 active and 32/128 quiet contrasts. Exact four-call success rose to 4/128. Both cohorts still failed.

In the [earlier trace panel](../trace/ENGLISH.md), Q7 free returns rose from 29/96 to 46/96 and joint answers from 11/96 to 23/96. Contradictions fell from 67/96 to 56/96 while verdicts stayed at 48/96. Interpreting the original inconsistency count as an intrinsic model property would overstate the evidence.

## Limits and review

Inference took 344.73 seconds for the main runs on one RTX 4070 Ti, 418.86 for the single-prompt repeat and 628.19 for the paired audit, including model loading and token preparation. System load varied. These are measured costs, with no throughput ranking.

**Internal review 5/10, Reject.** State validation 7, project replication 6, readout and mechanism 5, reproducibility 8. Four exercise families, a direction-by-family confound, one calibrated primary model, a post-score decoding finding and the absence of any intervention on neural states constrain interpretation. A useful follow-up would independently randomize whether a semantically irrelevant literal contains the correct answer token while holding behavior fixed, then test real output changes with constant digit frequencies on fresh projects.
