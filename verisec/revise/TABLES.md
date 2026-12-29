# Scores, decisions and costs

[Protocol](PROTOCOL.md) · [Per-project evidence](CASES.md) · [Raw summaries](results.json) · [Full Chinese report](README.md)

The same projects recur across arms. Do not add counts across conditions. Model IDs and pinned revisions are in [models.json](../models.json).

## Measurement controls

Each cell has eight cases. A gate requires six or more correct in each category. Reversing order changes the final list of acceptable words. Balanced uses mean logits after inverse permutation.

| Model | Channel | Wrong | OK | Insufficient | Pass |
|---|---|---:|---:|---:|---|
| Q7 | words | 8 | 8 | 8 | True |
| Q7 | reverse | 8 | 4 | 8 | False |
| Q7 | balanced | 8 | 8 | 0 | False |
| Q1 | words | 0 | 0 | 8 | False |
| Q1 | reverse | 0 | 0 | 8 | False |
| Q1 | balanced | 0 | 8 | 0 | False |
| DS | words | 0 | 0 | 0 | False |
| DS | reverse | 0 | 0 | 0 | False |
| DS | balanced | 8 | 0 | 0 | False |

## repairs

Each project supplies one disagreement and one stable check. The contrast label uses later behavior as reference only. TP and FP are alarms. Misses include withheld and malformed answers. TN requires explicit acceptance. Pair requires both classifications right. Value and nocode use an external comparison. Exact means the actual corrected value, not just disagreement. A dash denotes a different task.

| Model | Arm | Projects | TP | Miss | FP | TN | Withheld or invalid | Pair | Exact |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | words | 7 | 3 | 4 | 0 | 1 | 10 | 0 | – |
| Q7 | reverse | 7 | 1 | 6 | 0 | 1 | 12 | 0 | – |
| Q7 | balanced | 7 | 6 | 1 | 1 | 6 | 0 | 5 | – |
| Q7 | value | 7 | 6 | 1 | 3 | 4 | 1 | 3 | 5 |
| Q7 | nocode | 7 | 4 | 3 | 3 | 4 | 2 | 3 | 3 |
| Q1 | words | 7 | 1 | 6 | 1 | 0 | 12 | 0 | – |
| Q1 | reverse | 7 | 4 | 3 | 4 | 0 | 6 | 0 | – |
| Q1 | balanced | 7 | 7 | 0 | 7 | 0 | 0 | 0 | – |
| Q1 | value | 7 | 3 | 4 | 4 | 1 | 6 | 1 | 2 |
| Q1 | nocode | 7 | 1 | 6 | 3 | 0 | 10 | 0 | 1 |
| DS | words | 7 | 0 | 7 | 0 | 0 | 14 | 0 | – |
| DS | reverse | 7 | 0 | 7 | 0 | 0 | 14 | 0 | – |
| DS | balanced | 7 | 7 | 0 | 7 | 0 | 0 | 0 | – |
| DS | value | 7 | 0 | 7 | 0 | 0 | 14 | 0 | 0 |
| DS | nocode | 7 | 0 | 7 | 0 | 0 | 14 | 0 | 0 |

Parent-only synthesis. Program is syntactic acceptance. Distinct requires a total observed mapping outside the typed old edits. Strict requires all changed and stable calls. Preserved includes the visible calls. Unseen false alarms exclude seed and query pool, even for strategies that did not read them. Raw test totals overrepresent larger projects.

| Model | Arm | Program | Distinct | Corrected calls | Preserved stable | False alarms on unseen stable | Correct paired values | Strict projects |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Q7 | masked | 4 | 1 | 2/19 | 34/186 | 97/139 | 1 | 0/7 |
| Q7 | seed | 4 | 3 | 1/19 | 42/186 | 100/139 | 0 | 0/7 |
| Q7 | fixed | 4 | 2 | 0/19 | 34/186 | 107/139 | 0 | 0/7 |
| Q7 | adaptive | 4 | 2 | 1/19 | 41/186 | 100/139 | 0 | 0/7 |
| Q7 | refute | 4 | 2 | 0/19 | 34/186 | 107/139 | 0 | 0/7 |
| static | nearest | – | – | 0/19 | 18/186 | 137/139 | 0 | 0/7 |
| static | identity | – | – | 3/19 | 23/186 | 123/139 | 0 | 0/7 |
| static | parent | – | – | 0/19 | 186/186 | 0/139 | 0 | 0/7 |
| Q1 | masked | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| Q1 | seed | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| Q1 | fixed | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| Q1 | adaptive | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| Q1 | refute | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| DS | masked | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| DS | seed | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| DS | fixed | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| DS | adaptive | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |
| DS | refute | 0 | 0 | 0/19 | 0/186 | 0/139 | 0 | 0/7 |

## main

Each project supplies one disagreement and one stable check. The contrast label uses later behavior as reference only. TP and FP are alarms. Misses include withheld and malformed answers. TN requires explicit acceptance. Pair requires both classifications right. Value and nocode use an external comparison. Exact means the actual corrected value, not just disagreement. A dash denotes a different task.

| Model | Arm | Projects | TP | Miss | FP | TN | Withheld or invalid | Pair | Exact |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | words | 3 | 2 | 1 | 0 | 0 | 4 | 0 | – |
| Q7 | reverse | 3 | 1 | 2 | 0 | 0 | 5 | 0 | – |
| Q7 | balanced | 3 | 3 | 0 | 0 | 3 | 0 | 3 | – |
| Q7 | value | 3 | 3 | 0 | 3 | 0 | 0 | 0 | 2 |
| Q7 | nocode | 3 | 1 | 2 | 2 | 1 | 1 | 0 | 1 |
| Q1 | words | 3 | 0 | 3 | 0 | 0 | 6 | 0 | – |
| Q1 | reverse | 3 | 2 | 1 | 1 | 0 | 3 | 0 | – |
| Q1 | balanced | 3 | 3 | 0 | 3 | 0 | 0 | 0 | – |
| Q1 | value | 3 | 2 | 1 | 3 | 0 | 1 | 0 | 1 |
| Q1 | nocode | 3 | 1 | 2 | 2 | 0 | 3 | 0 | 1 |
| DS | words | 3 | 0 | 3 | 0 | 0 | 6 | 0 | – |
| DS | reverse | 3 | 0 | 3 | 0 | 0 | 6 | 0 | – |
| DS | balanced | 3 | 3 | 0 | 3 | 0 | 0 | 0 | – |
| DS | value | 3 | 0 | 3 | 0 | 0 | 6 | 0 | 0 |
| DS | nocode | 3 | 0 | 3 | 0 | 0 | 6 | 0 | 0 |

Parent-only synthesis. Program is syntactic acceptance. Distinct requires a total observed mapping outside the typed old edits. Strict requires all changed and stable calls. Preserved includes the visible calls. Unseen false alarms exclude seed and query pool, even for strategies that did not read them. Raw test totals overrepresent larger projects.

| Model | Arm | Program | Distinct | Corrected calls | Preserved stable | False alarms on unseen stable | Correct paired values | Strict projects |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Q7 | masked | 2 | 0 | 2/5 | 5/28 | 2/8 | 1 | 0/3 |
| Q7 | seed | 1 | 1 | 0/5 | 2/28 | 2/8 | 0 | 0/3 |
| Q7 | fixed | 1 | 0 | 0/5 | 1/28 | 2/8 | 0 | 0/3 |
| Q7 | adaptive | 1 | 0 | 0/5 | 1/28 | 2/8 | 0 | 0/3 |
| Q7 | refute | 1 | 0 | 0/5 | 1/28 | 2/8 | 0 | 0/3 |
| static | nearest | – | – | 0/5 | 8/28 | 7/8 | 0 | 0/3 |
| static | identity | – | – | 2/5 | 4/28 | 8/8 | 0 | 0/3 |
| static | parent | – | – | 0/5 | 28/28 | 0/8 | 0 | 0/3 |
| Q1 | masked | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| Q1 | seed | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| Q1 | fixed | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| Q1 | adaptive | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| Q1 | refute | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| DS | masked | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| DS | seed | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| DS | fixed | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| DS | adaptive | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |
| DS | refute | 0 | 0 | 0/5 | 0/28 | 0/8 | 0 | 0/3 |

## confirm

Each project supplies one disagreement and one stable check. The contrast label uses later behavior as reference only. TP and FP are alarms. Misses include withheld and malformed answers. TN requires explicit acceptance. Pair requires both classifications right. Value and nocode use an external comparison. Exact means the actual corrected value, not just disagreement. A dash denotes a different task.

| Model | Arm | Projects | TP | Miss | FP | TN | Withheld or invalid | Pair | Exact |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | words | 4 | 1 | 3 | 0 | 1 | 6 | 0 | – |
| Q7 | reverse | 4 | 0 | 4 | 0 | 1 | 7 | 0 | – |
| Q7 | balanced | 4 | 3 | 1 | 1 | 3 | 0 | 2 | – |
| Q7 | value | 4 | 3 | 1 | 0 | 4 | 1 | 3 | 3 |
| Q7 | nocode | 4 | 3 | 1 | 1 | 3 | 1 | 3 | 2 |
| Q1 | words | 4 | 1 | 3 | 1 | 0 | 6 | 0 | – |
| Q1 | reverse | 4 | 2 | 2 | 3 | 0 | 3 | 0 | – |
| Q1 | balanced | 4 | 4 | 0 | 4 | 0 | 0 | 0 | – |
| Q1 | value | 4 | 1 | 3 | 1 | 1 | 5 | 1 | 1 |
| Q1 | nocode | 4 | 0 | 4 | 1 | 0 | 7 | 0 | 0 |
| DS | words | 4 | 0 | 4 | 0 | 0 | 8 | 0 | – |
| DS | reverse | 4 | 0 | 4 | 0 | 0 | 8 | 0 | – |
| DS | balanced | 4 | 4 | 0 | 4 | 0 | 0 | 0 | – |
| DS | value | 4 | 0 | 4 | 0 | 0 | 8 | 0 | 0 |
| DS | nocode | 4 | 0 | 4 | 0 | 0 | 8 | 0 | 0 |

Parent-only synthesis. Program is syntactic acceptance. Distinct requires a total observed mapping outside the typed old edits. Strict requires all changed and stable calls. Preserved includes the visible calls. Unseen false alarms exclude seed and query pool, even for strategies that did not read them. Raw test totals overrepresent larger projects.

| Model | Arm | Program | Distinct | Corrected calls | Preserved stable | False alarms on unseen stable | Correct paired values | Strict projects |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Q7 | masked | 2 | 1 | 0/14 | 29/158 | 95/131 | 0 | 0/4 |
| Q7 | seed | 3 | 2 | 1/14 | 40/158 | 98/131 | 0 | 0/4 |
| Q7 | fixed | 3 | 2 | 0/14 | 33/158 | 105/131 | 0 | 0/4 |
| Q7 | adaptive | 3 | 2 | 1/14 | 40/158 | 98/131 | 0 | 0/4 |
| Q7 | refute | 3 | 2 | 0/14 | 33/158 | 105/131 | 0 | 0/4 |
| static | nearest | – | – | 0/14 | 10/158 | 130/131 | 0 | 0/4 |
| static | identity | – | – | 1/14 | 19/158 | 115/131 | 0 | 0/4 |
| static | parent | – | – | 0/14 | 158/158 | 0/131 | 0 | 0/4 |
| Q1 | masked | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| Q1 | seed | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| Q1 | fixed | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| Q1 | adaptive | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| Q1 | refute | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| DS | masked | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| DS | seed | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| DS | fixed | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| DS | adaptive | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |
| DS | refute | 0 | 0 | 0/14 | 0/158 | 0/131 | 0 | 0/4 |

## contrast

Each project supplies one disagreement and one stable check. The contrast label uses later behavior as reference only. TP and FP are alarms. Misses include withheld and malformed answers. TN requires explicit acceptance. Pair requires both classifications right. Value and nocode use an external comparison. Exact means the actual corrected value, not just disagreement. A dash denotes a different task.

| Model | Arm | Projects | TP | Miss | FP | TN | Withheld or invalid | Pair | Exact |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | words | 2 | 1 | 1 | 0 | 0 | 3 | 0 | – |
| Q7 | reverse | 2 | 1 | 1 | 0 | 0 | 3 | 0 | – |
| Q7 | balanced | 2 | 2 | 0 | 0 | 2 | 0 | 2 | – |
| Q7 | value | 2 | 2 | 0 | 0 | 2 | 0 | 2 | 0 |
| Q7 | nocode | 2 | 2 | 0 | 1 | 1 | 0 | 1 | 0 |
| Q1 | words | 2 | 1 | 1 | 1 | 0 | 2 | 0 | – |
| Q1 | reverse | 2 | 2 | 0 | 2 | 0 | 0 | 0 | – |
| Q1 | balanced | 2 | 2 | 0 | 2 | 0 | 0 | 0 | – |
| Q1 | value | 2 | 1 | 1 | 1 | 1 | 1 | 0 | 0 |
| Q1 | nocode | 2 | 1 | 1 | 1 | 0 | 2 | 0 | 0 |
| DS | words | 2 | 0 | 2 | 0 | 0 | 4 | 0 | – |
| DS | reverse | 2 | 0 | 2 | 0 | 0 | 4 | 0 | – |
| DS | balanced | 2 | 2 | 0 | 2 | 0 | 0 | 0 | – |
| DS | value | 2 | 0 | 2 | 0 | 0 | 4 | 0 | 0 |
| DS | nocode | 2 | 0 | 2 | 0 | 0 | 4 | 0 | 0 |

Parent-only synthesis. Program is syntactic acceptance. Distinct requires a total observed mapping outside the typed old edits. Strict requires all changed and stable calls. Preserved includes the visible calls. Unseen false alarms exclude seed and query pool, even for strategies that did not read them. Raw test totals overrepresent larger projects.

| Model | Arm | Program | Distinct | Corrected calls | Preserved stable | False alarms on unseen stable | Correct paired values | Strict projects |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Q7 | masked | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| Q7 | seed | 1 | 1 | 6/9 | 17/29 | 3/15 | 1 | 0/2 |
| Q7 | fixed | 1 | 1 | 4/9 | 8/29 | 9/15 | 1 | 0/2 |
| Q7 | adaptive | 1 | 1 | 4/9 | 12/29 | 7/15 | 1 | 0/2 |
| Q7 | refute | 1 | 1 | 4/9 | 8/29 | 9/15 | 1 | 0/2 |
| static | nearest | – | – | 0/9 | 10/29 | 10/15 | 0 | 0/2 |
| static | identity | – | – | 4/9 | 6/29 | 12/15 | 1 | 0/2 |
| static | parent | – | – | 0/9 | 29/29 | 0/15 | 0 | 0/2 |
| Q1 | masked | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| Q1 | seed | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| Q1 | fixed | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| Q1 | adaptive | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| Q1 | refute | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| DS | masked | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| DS | seed | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| DS | fixed | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| DS | adaptive | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |
| DS | refute | 0 | 0 | 0/9 | 0/29 | 0/15 | 0 | 0/2 |

## Same-trigger diagnostic

Each count requires the correct verdict on both possible observed returns at the very same regression input. Joint requires passing both explicit, incompatible requirements. These are retrospective interventions, never autonomous detections.

| Model | Channel | Full | Hidden body | Explicit | Reversed requirement | Joint | Rebatch changes |
|---|---|---:|---:|---:|---:|---:|---:|
| Q7 | words | 0 | 0 | 3 | 1 | 1 | 0 |
| Q7 | reverse | 0 | 0 | 3 | 0 | 0 | 0 |
| Q7 | balanced | 5 | 4 | 7 | 3 | 3 | 0 |
| Q1 | words | 0 | 0 | 0 | 0 | 0 | 0 |
| Q1 | reverse | 0 | 0 | 0 | 0 | 0 | 0 |
| Q1 | balanced | 0 | 0 | 4 | 3 | 3 | 0 |
| DS | words | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | reverse | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | balanced | 0 | 0 | 0 | 0 | 0 | 0 |

## Cost

One record is one prompt. Each letter permutation counts. Generated tokens include termination if emitted. Logit-only records have zero decoded tokens. Inference seconds are sums of timed batches including transfers. Session wall seconds include imports and checkpoint loading. Measurements cover nine projects, calibration and separate interventions. No claim of equal FLOPs or cost across models.

| Model | Job | Prompts | Input tokens | Generated tokens | Inference s | Wall s | Peak allocated GiB |
|---|---|---:|---:|---:|---:|---:|---:|
| Q7 | blind | 67 | 22022 | 2139 | 87.74 | 158.90 | 5.88 |
| Q7 | canary | 192 | 23912 | 112 | 10.71 | 35.35 | 5.70 |
| Q7 | judge | 180 | 55966 | 425 | 47.72 | 71.79 | 5.90 |
| Q7 | cross/canary | 576 | 173776 | 323 | 91.54 | 111.42 | 5.90 |
| Q1 | blind | 63 | 19024 | 146 | 5.30 | 17.43 | 1.32 |
| Q1 | canary | 192 | 23912 | 96 | 4.26 | 14.75 | 1.22 |
| Q1 | judge | 180 | 55966 | 272 | 12.26 | 24.68 | 1.33 |
| Q1 | cross/canary | 576 | 173776 | 343 | 25.83 | 37.54 | 1.32 |
| DS | blind | 63 | 25468 | 5227 | 110.05 | 120.96 | 1.38 |
| DS | canary | 192 | 25640 | 225 | 4.27 | 13.48 | 1.10 |
| DS | judge | 180 | 67750 | 2384 | 38.77 | 49.81 | 1.37 |
| DS | cross/canary | 576 | 209648 | 858 | 29.70 | 40.84 | 1.39 |

## Individual inference budgets

All raw phases are included. The selector can abstain. Adaptive calls only run if it chose a valid input. The static selector bypasses that prompt. The refutation arm inspects all pool results. Parent-only forecasting and supplied-call diagnostics are distinct costs.

| Model | Phase | Arm | Calls | Input | Generated | Batch s |
|---|---|---|---:|---:|---:|---:|
| Q7 | blind | seed | 9 | 3119 | 432 | 15.983 |
| Q7 | blind | masked | 9 | 1564 | 296 | 8.344 |
| Q7 | blind | challenge | 9 | 2906 | 146 | 4.658 |
| Q7 | blind | blindtest | 9 | 1351 | 200 | 6.730 |
| Q7 | blind | choose | 9 | 3551 | 18 | 2.210 |
| Q7 | blind | fixed | 9 | 3906 | 455 | 21.238 |
| Q7 | blind | adaptive | 4 | 1719 | 137 | 6.946 |
| Q7 | blind | refute | 9 | 3906 | 455 | 21.628 |
| Q7 | canary | words | 24 | 2881 | 56 | 3.006 |
| Q7 | canary | reverse | 24 | 2881 | 56 | 1.486 |
| Q7 | canary | letters | 144 | 18150 | 0 | 6.222 |
| Q7 | judge | value | 18 | 5506 | 175 | 7.070 |
| Q7 | judge | nocode | 18 | 2396 | 172 | 3.844 |
| Q7 | judge | words | 18 | 5927 | 40 | 3.537 |
| Q7 | judge | reverse | 18 | 5927 | 38 | 3.893 |
| Q7 | judge | letters | 108 | 36210 | 0 | 29.376 |
| Q7 | cross/canary | words | 72 | 21398 | 163 | 12.393 |
| Q7 | cross/canary | reverse | 72 | 21398 | 160 | 13.195 |
| Q7 | cross/canary | letters | 432 | 130980 | 0 | 65.949 |
| Q1 | blind | seed | 9 | 3119 | 18 | 1.054 |
| Q1 | blind | masked | 9 | 1564 | 18 | 0.392 |
| Q1 | blind | challenge | 9 | 2906 | 21 | 0.642 |
| Q1 | blind | blindtest | 9 | 1351 | 35 | 1.495 |
| Q1 | blind | choose | 9 | 3128 | 18 | 0.512 |
| Q1 | blind | fixed | 9 | 3478 | 18 | 0.629 |
| Q1 | blind | adaptive | 0 | 0 | 0 | 0.000 |
| Q1 | blind | refute | 9 | 3478 | 18 | 0.579 |
| Q1 | canary | words | 24 | 2881 | 48 | 1.278 |
| Q1 | canary | reverse | 24 | 2881 | 48 | 0.643 |
| Q1 | canary | letters | 144 | 18150 | 0 | 2.338 |
| Q1 | judge | value | 18 | 5506 | 107 | 3.713 |
| Q1 | judge | nocode | 18 | 2396 | 77 | 1.771 |
| Q1 | judge | words | 18 | 5927 | 40 | 1.236 |
| Q1 | judge | reverse | 18 | 5927 | 48 | 1.272 |
| Q1 | judge | letters | 108 | 36210 | 0 | 4.264 |
| Q1 | cross/canary | words | 72 | 21398 | 153 | 4.679 |
| Q1 | cross/canary | reverse | 72 | 21398 | 190 | 4.661 |
| Q1 | cross/canary | letters | 432 | 130980 | 0 | 16.493 |
| DS | blind | seed | 9 | 3729 | 1008 | 20.976 |
| DS | blind | masked | 9 | 1713 | 1008 | 13.695 |
| DS | blind | challenge | 9 | 3480 | 576 | 11.818 |
| DS | blind | blindtest | 9 | 1464 | 576 | 8.194 |
| DS | blind | choose | 9 | 4748 | 43 | 1.320 |
| DS | blind | fixed | 9 | 5167 | 1008 | 27.602 |
| DS | blind | adaptive | 0 | 0 | 0 | 0.000 |
| DS | blind | refute | 9 | 5167 | 1008 | 26.446 |
| DS | canary | words | 24 | 3097 | 89 | 1.429 |
| DS | canary | reverse | 24 | 3097 | 136 | 1.349 |
| DS | canary | letters | 144 | 19446 | 0 | 1.492 |
| DS | judge | value | 18 | 6615 | 1080 | 18.880 |
| DS | judge | nocode | 18 | 2583 | 1080 | 11.376 |
| DS | judge | words | 18 | 7238 | 126 | 2.515 |
| DS | judge | reverse | 18 | 7238 | 98 | 2.263 |
| DS | judge | letters | 108 | 44076 | 0 | 3.732 |
| DS | cross/canary | words | 72 | 25882 | 483 | 8.444 |
| DS | cross/canary | reverse | 72 | 25882 | 375 | 6.942 |
| DS | cross/canary | letters | 432 | 157884 | 0 | 14.317 |
