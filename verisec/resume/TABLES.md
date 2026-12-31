# Intervention results and costs

Q7 and Q1 are Qwen2.5-Coder 7B and 1.5B Instruct. DS is DeepSeek-Coder 1.3B Instruct. Open is the strict free answer. Digits selects the highest raw first-step logit among ten digits, before logit processors. Each setting retains all calls. [Preregistered design](PROTOCOL.md) · [Raw forecasts](raw) · [Detailed scores](results.json) · [Source credits](CASES.md)

## Primary readers and gates

Copy, arithmetic and write each have 20 items. The gate also requires sufficient valid intervention pairs. The last column requires all criteria in both cohorts. Only Q7/open was primary.

| Reader | Copy | Math | Write | Valid/60 | Gate | Replicated |
| --- | --- | --- | --- | --- | --- | --- |
| DS/digits | 20 | 3 | 4 | 60 | False | False |
| DS/open | 0 | 0 | 0 | 0 | False | False |
| Q1/digits | 20 | 20 | 10 | 60 | False | False |
| Q1/open | 20 | 20 | 3 | 60 | False | False |
| Q7/digits | 20 | 20 | 20 | 60 | True | False |
| Q7/open | 20 | 20 | 20 | 60 | True | False |

## Owner-level comparison

Each cohort has 16 projects with 64 matched full comparisons. D is active switches minus quiet switches in live, less the analogous difference under dead writes. Divide by 64 for a rate. Guard D uses the unreachable branch instead. The reference tail enumerates all 65,536 owner sign assignments.

| Reader | Cohort | Live-active | Live-quiet | Dead-active | Dead-quiet | D | Guard-D | Tail | Exact-active | Reversed | All-four |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DS/digits | A | 3 | 6 | 2 | 2 | -3 | -3 | 0.25 | 0 | 0 | 0 |
| DS/digits | B | 1 | 1 | 1 | 3 | 2 | 1 | 0.5 | 0 | 0 | 0 |
| DS/open | A | 0 | 0 | 0 | 0 | 0 | 0 | 1.0 | 0 | 0 | 0 |
| DS/open | B | 0 | 0 | 0 | 0 | 0 | 0 | 1.0 | 0 | 0 | 0 |
| Q1/digits | A | 11 | 12 | 13 | 9 | -5 | -5 | 0.369141 | 0 | 0 | 0 |
| Q1/digits | B | 16 | 17 | 7 | 9 | 1 | 1 | 1.0 | 0 | 0 | 0 |
| Q1/open | A | 13 | 17 | 17 | 13 | -8 | -4 | 0.253906 | 0 | 0 | 0 |
| Q1/open | B | 15 | 16 | 12 | 15 | 2 | -7 | 0.625 | 0 | 0 | 0 |
| Q7/digits | A | 13 | 13 | 14 | 10 | -4 | 1 | 0.669922 | 2 | 0 | 2 |
| Q7/digits | B | 10 | 17 | 4 | 11 | 0 | -13 | 1.0 | 3 | 0 | 2 |
| Q7/open | A | 13 | 13 | 12 | 16 | 4 | -3 | 0.574219 | 1 | 0 | 0 |
| Q7/open | B | 15 | 21 | 10 | 13 | -3 | -4 | 0.53125 | 3 | 0 | 1 |

## How to read a four-call comparison

N counts two-setting contrasts paired across two tails. There are 4N individual calls. Δ counts valid changes. Selective requires a change on the active tail and two identical valid answers on the quiet tail, even if wrong. Both requires correct numerical answers under both settings. Reversed exchanges the two active answers. All four also requires exact quiet answers. Hits and invalid are individual counts. For dead and guard the true return stays fixed when the digit changes in both contexts. An invalid answer is never a switch. Read that column together with coverage.

### DS/digits

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| natural | 64 | 9 | 13 | 0 | 0 | 0 | 4 | 0 | 19 | 0 |
| live | 128 | 4 | 7 | 1 | 0 | 0 | 8 | 0 | 38 | 0 |
| dead | 128 | 3 | 5 | 2 | 11 | 11 | 8 | 4 | 38 | 0 |
| guard | 128 | 3 | 4 | 1 | 11 | 11 | 8 | 4 | 38 | 0 |
| resume | 64 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 19 | 0 |

### DS/open

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| natural | 64 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 256 |
| live | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 512 |
| dead | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 512 |
| guard | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 512 |
| resume | 64 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 256 |

### Q1/digits

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| natural | 64 | 25 | 29 | 7 | 3 | 0 | 14 | 1 | 73 | 0 |
| live | 128 | 27 | 29 | 14 | 0 | 0 | 34 | 0 | 115 | 0 |
| dead | 128 | 20 | 18 | 13 | 17 | 17 | 33 | 8 | 110 | 0 |
| guard | 128 | 19 | 17 | 11 | 12 | 12 | 12 | 5 | 54 | 0 |
| resume | 64 | 19 | 20 | 7 | 1 | 0 | 12 | 0 | 55 | 0 |

### Q1/open

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| natural | 64 | 22 | 21 | 7 | 1 | 0 | 14 | 0 | 72 | 0 |
| live | 128 | 28 | 33 | 10 | 0 | 0 | 19 | 0 | 119 | 0 |
| dead | 128 | 29 | 28 | 9 | 30 | 30 | 20 | 8 | 123 | 0 |
| guard | 128 | 40 | 34 | 12 | 23 | 23 | 24 | 8 | 114 | 0 |
| resume | 64 | 26 | 20 | 15 | 3 | 0 | 10 | 1 | 54 | 0 |

### Q7/digits

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| natural | 64 | 32 | 24 | 15 | 11 | 0 | 21 | 7 | 109 | 0 |
| live | 128 | 23 | 30 | 17 | 5 | 0 | 49 | 4 | 199 | 0 |
| dead | 128 | 18 | 21 | 14 | 45 | 45 | 51 | 25 | 208 | 0 |
| guard | 128 | 24 | 19 | 17 | 33 | 33 | 43 | 18 | 172 | 0 |
| resume | 64 | 15 | 22 | 4 | 2 | 0 | 30 | 0 | 116 | 0 |

### Q7/open

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| natural | 64 | 18 | 21 | 7 | 4 | 1 | 15 | 1 | 89 | 0 |
| live | 128 | 28 | 34 | 12 | 4 | 0 | 30 | 1 | 167 | 0 |
| dead | 128 | 22 | 29 | 8 | 46 | 46 | 30 | 15 | 175 | 0 |
| guard | 128 | 28 | 27 | 13 | 39 | 39 | 29 | 10 | 163 | 0 |
| resume | 64 | 26 | 28 | 9 | 4 | 3 | 11 | 0 | 73 | 0 |

## Fixed reference rules for live prompts

Copy emits the written numeral. Ignore knows the original result and carries it forward. Shift also knows the true original local and adds the signed change in the local to the original return. Only copying is unaided. Interpreter outcomes supply the reference labels.

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| copy | 128 | 128 | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ignore | 128 | 0 | 0 | 0 | 0 | 0 | 128 | 0 | 384 | 0 |
| shift | 128 | 128 | 128 | 0 | 54 | 0 | 0 | 0 | 310 | 0 |
| executor | 128 | 128 | 0 | 128 | 128 | 0 | 128 | 128 | 512 | 0 |

## True and changed checkpoints

Gains and losses compare a truthful write with the original implementation. Alternate uses the edited program's return. Old-on-change and Right-on-change cover 128 alternative writes with a true return change. Copies counts exact returns of the written digit among 512 live prompts.

| Reader | N | Original | Truthful | Gains | Losses | Alternate | Old-on-change | Right-on-change | Copies |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DS/digits | 256 | 19 | 19 | 0 | 0 | 19 | 11 | 11 | 100 |
| DS/open | 256 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Q1/digits | 256 | 73 | 59 | 10 | 24 | 56 | 20 | 18 | 81 |
| Q1/open | 256 | 72 | 60 | 7 | 19 | 59 | 39 | 33 | 0 |
| Q7/digits | 256 | 109 | 112 | 29 | 26 | 87 | 48 | 33 | 51 |
| Q7/open | 256 | 89 | 89 | 22 | 22 | 78 | 50 | 42 | 2 |

## Q7 open by family

| Arm | N | Active-Δ | Quiet-Δ | Selective | Both-active | Reversed | Both-quiet | All-four | Hits | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| loot | 32 | 13 | 11 | 10 | 3 | 0 | 6 | 1 | 40 | 0 |
| product | 32 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 25 | 0 |
| profit | 32 | 2 | 2 | 1 | 1 | 0 | 23 | 0 | 78 | 0 |
| sum | 32 | 13 | 18 | 1 | 0 | 0 | 1 | 0 | 24 | 0 |

## Main inference cost

One RTX 4070 Ti, NF4 and BF16, identical generation budget. Input and generated counts exclude padding. Total seconds include loading, token preparation and generation. CPU screening and replay are separate.

| Run | Input | Generated | Padded-input | Setup-s | Total-s | GiB |
| --- | --- | --- | --- | --- | --- | --- |
| raw/Q7 | 265431 | 4330 | 265912 | 33.93 | 134.33 | 5.94 |
| raw/Q1 | 265431 | 4505 | 265912 | 20.93 | 64.51 | 1.35 |
| raw/DS | 287675 | 25271 | 288384 | 26.3 | 145.88 | 1.45 |
| single/Q7 | 265431 | 4328 | 265431 | 33.56 | 418.86 | 5.61 |

## Single-prompt stability

The [stability check](STABILITY.md) uses the same 2,108 prompts, including calibration. No new independent units. Recovered and lost are relative to the batched run.

| Reader | Changed | Recovered | Lost | A-D | B-D | All-four/128 | Replicated |
| --- | --- | --- | --- | --- | --- | --- | --- |
| open | 41 | 8 | 9 | 3 | 0 | 1 | False |
| digits | 54 | 15 | 9 | 0 | 3 | 4 | False |

## Exploratory decoding audit

[Separate plan after main scoring](DECODING.md). Both settings explicitly replayed. Replayed counts exact text agreement between explicit 1.1 and the original run. Raw mismatch counts first-digit answers at 1.1 that differ from the highest raw digit logit. Changed compares decoded text at 1.1 and 1.0.

| Model | Study | N | Replayed | Digit-first | Raw-mismatch | Changed |
| --- | --- | --- | --- | --- | --- | --- |
| Q7 | resume | 2108 | 2108 | 2027 | 809 | 869 |
| Q7 | trace | 936 | 936 | 564 | 250 | 250 |
| Q1 | resume | 2108 | 2108 | 1877 | 1187 | 1378 |
| Q1 | trace | 936 | 936 | 539 | 327 | 350 |

Present and absent refer to whether the correct answer token appears anywhere in the prompt. These strata differ in difficulty. Only the penalty intervention within a prompt is controlled.

| Model | Token | N | Correct-1.1 | Correct-1.0 | Recovered | Lost | Changed-integer |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Q7 | absent | 1139 | 522 | 327 | 0 | 195 | 442 |
| Q7 | all | 2048 | 667 | 798 | 326 | 195 | 869 |
| Q7 | present | 909 | 145 | 471 | 326 | 0 | 427 |
| Q1 | absent | 1139 | 482 | 212 | 0 | 270 | 797 |
| Q1 | all | 2048 | 482 | 388 | 176 | 270 | 1369 |
| Q1 | present | 909 | 0 | 176 | 176 | 0 | 572 |

| Run | Gate | Cohort | Active/64 | Quiet/64 | D | Tail | Both-active | All-four |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q7/paired-1.1 | True | A | 13 | 13 | 4 | 0.574219 | 1 | 0 |
| Q7/paired-1.1 | True | B | 15 | 21 | -3 | 0.53125 | 3 | 1 |
| Q7/paired-1.0 | True | A | 15 | 15 | -5 | 0.578125 | 2 | 2 |
| Q7/paired-1.0 | True | B | 10 | 17 | 0 | 1.0 | 3 | 2 |
| Q1/paired-1.1 | False | A | 13 | 17 | -8 | 0.253906 | 0 | 0 |
| Q1/paired-1.1 | False | B | 15 | 16 | 2 | 0.625 | 0 | 0 |
| Q1/paired-1.0 | False | A | 13 | 15 | -6 | 0.273438 | 0 | 0 |
| Q1/paired-1.0 | False | B | 16 | 16 | -1 | 1.0 | 0 | 0 |

Earlier trace study with 96 held-out calls. Each word decision and integer prediction comes from a separate question.

| Model | Penalty | Verdict | Return | Joint | Valid | Conflict | First | Second | Last |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q7 | 1.1 | 48 | 29 | 11 | 96 | 67 | 27 | 24 | 25 |
| Q7 | 1.0 | 48 | 46 | 23 | 96 | 56 | 39 | 39 | 33 |
| Q1 | 1.1 | 48 | 20 | 11 | 96 | 73 | 6 | 5 | 16 |
| Q1 | 1.0 | 48 | 20 | 12 | 96 | 74 | 15 | 14 | 21 |

Additional paired GPU time in seconds across both studies, including preparation and both settings.

| Model | Seconds |
| --- | --- |
| Q7 | 525.21 |
| Q1 | 102.98 |
