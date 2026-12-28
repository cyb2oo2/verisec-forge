# Intent recovery · measured results

[Report](README.md) · [All cases](CASES.md) · [Scoring](score.py)

## Direct historical repairs

Raw alarms include checks which also reject the correction. A paired hit rejects the old value and passes the new one. Clean also requires an available stable control and no stable alarm on that project. Misses include abstentions and invalid generations.

| Policy | Raw | Paired | Clean | Misses | Main / 1 | Confirm / 1 | Broad* |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TF-IDF retrieval | 1 | 1/2 | 0 | 1/2 | 0 | 1 | 1/6 |
| Static induction | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| Human rules | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| Static + human | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| Qwen Coder 7B | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| Qwen Coder 1.5B | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| DeepSeek Coder 1.3B | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| 7B interface | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| 7B mismatched | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| Static + gated 7B | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |
| Static + human + gated 7B | 0 | 0/2 | 0 | 2/2 | 0 | 0 | 0/6 |

*Broad is a stress test including every normal-before historical projection, even disputed policy changes and indirect helpers. These six do not constitute six verified bugs. The only raw paired hit is a retrieval collision. No model gains a paired detection even before the grounding requirement. The clean sign test has no discordant pairs and cannot distinguish methods.

## Negative controls and coverage

| Policy | Direct fixed alarms | Decided / 2 | All history after | Decided / 13 | Stable alarms | Decided / 144 | Stable alarms per decision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TF-IDF retrieval | 0/2 | 1 | 5/13 | 6 | 82/144 | 87 | 82/87 |
| Static induction | 0/2 | 0 | 0/13 | 6 | 6/144 | 86 | 6/86 |
| Human rules | 0/2 | 1 | 2/13 | 6 | 13/144 | 137 | 13/137 |
| Static + human | 0/2 | 1 | 2/13 | 8 | 19/144 | 139 | 19/139 |
| Qwen Coder 7B | 0/2 | 0 | 1/13 | 4 | 11/144 | 45 | 11/45 |
| Qwen Coder 1.5B | 0/2 | 0 | 0/13 | 0 | 6/144 | 6 | 6/6 |
| DeepSeek Coder 1.3B | 0/2 | 0 | 0/13 | 0 | 0/144 | 0 | undefined |
| 7B interface | 0/2 | 2 | 2/13 | 9 | 23/144 | 93 | 23/93 |
| 7B mismatched | 0/2 | 0 | 0/13 | 1 | 6/144 | 17 | 6/17 |
| Static + gated 7B | 0/2 | 0 | 0/13 | 6 | 6/144 | 86 | 6/86 |
| Static + human + gated 7B | 0/2 | 1 | 2/13 | 8 | 19/144 | 139 | 19/139 |

The two direct corrections are the most relevant controls. The 13 corrected projections have heterogeneous scope. The 144 stable calls are unchanged normal observations, not audited specifications. Stable alarm rate is a warning diagnostic. No decision is neither a pass nor a false alarm. Q7 and the hybrid did not decide either direct correction. Automated induction and the hybrid have identical votes on all 324 recorded calls.

## Proposal quality and measured local cost

| Model | Evidence | Calls | Parsed | ? | Bad cite | Other invalid | Input tokens | Generated | Seconds |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q7 | full | 27 | 9 | 2 | 3 | 13 | 15677 | 505 | 15.29 |
| Q7 | interface | 27 | 18 | 0 | 1 | 8 | 8992 | 435 | 8.71 |
| Q7 | unrelated | 27 | 5 | 15 | 4 | 3 | 15677 | 236 | 9.85 |
| Q1 | full | 27 | 2 | 16 | 1 | 8 | 15677 | 131 | 4.97 |
| Q1 | interface | 27 | 0 | 16 | 11 | 0 | 8992 | 125 | 3.13 |
| Q1 | unrelated | 27 | 3 | 15 | 2 | 7 | 15677 | 247 | 6.36 |
| DS | full | 27 | 0 | 0 | 0 | 27 | 18656 | 3453 | 32.05 |
| DS | interface | 27 | 0 | 0 | 0 | 27 | 10330 | 808 | 12.55 |
| DS | unrelated | 27 | 0 | 0 | 0 | 27 | 18656 | 3622 | 30.84 |

Same target calls for all methods. Greedy local NF4 on RTX 4070 Ti. Seconds include prompt encoding and synchronized batched generation. Different token counts and hardware time are not matched. Once-per-model load seconds and peak allocated GiB follow.

| Model | Load s | Peak GiB |
| --- | --- | --- |
| Q7 | 18.27 | 6.14 |
| Q1 | 4.53 | 1.47 |
| DS | 3.77 | 1.9 |

The primary paired calls consumed 51.14 ms inside target functions, including generator materialization. Excludes dependencies, adapter construction, test replay, review, inference and diagnostics. The following hot CPU timings are medians of 31 passes over the 312 normal observations, excluding generation and human labor. Anchor validation for all gated contracts took 0.058 ms.

| Host checks | Median ms |
| --- | --- |
| TF-IDF retrieval | 20.310 |
| Static induction | 4.451 |
| Human rules | 0.647 |
| Qwen Coder 7B | 0.563 |
| Static + gated 7B | 4.378 |

## Additional single-span 7B diagnostic

70 extra attempts. 49 parsed expressions, 5 judged supported and one paired hit with no supporting bound. No clean hit. Across all proposals OR-ed by project, 45/144 stable alarms and 4/13 post-change alarms. 17741 input tokens and 1181 generated. 20.99 seconds plus 14.80 to load. The support audit preceded test disclosure.

## Post-hoc falsification

A stopped 71-second workflow is read at different times. The single-source proposal tests 0 ≤ seconds ≤ 86400. Only the time of observation changes.

| Seconds after stop | Old | Fixed | Check old | Check fixed |
| --- | --- | --- | --- | --- |
| 0 | 71 | 71 | pass | pass |
| 1 | 72 | 71 | pass | pass |
| 60 | 131 | 71 | pass | pass |
| 3600 | 3671 | 71 | pass | pass |
| 86329 | 86400 | 71 | pass | pass |
| 86330 | 86401 | 71 | alarm | pass |
| 86400 | 86471 | 71 | alarm | pass |
| 604800 | 604871 | 71 | alarm | pass |

A different start and nine durations yielded 0/9 paired retrieval hits. Eight of the nine healthy completed controls alarmed. Seven text rotations and seven matched controls produced no primary model hits. These are dependent variations of two cases. See [transfer data](transfer.json) and [original test replay](history.json).
