# Matched measurements and test selection

Q7 and Q3 denote Qwen2.5-Coder 7B and 3B Instruct. N2 is Qwen3.5 2B. DS is DeepSeek-Coder 1.3B Instruct. **DS failed calibration. Treat its numbers as interface diagnostics only.** A and B are the prespecified groups. AB is descriptive. See [the protocol](PROTOCOL.md) for thresholds and [cost rules](COST.md).

## Calibration and costs

Twenty examples per control. Valid and Whole are out of 60. The selected interface follows the priority order in [calibration](CALIBRATION.md).

| Model | Interface | Copy | Math | Write | Valid | Whole | Pass |
|---|---|---|---|---|---|---|---|
| Q7 | completion | 19 | 19 | 20 | 60 | 0 | True |
| Q7 | plain | 20 | 20 | 20 | 60 | 60 | True |
| Q7 | prefix | 20 | 20 | 20 | 60 | 60 | True |
| Q7 | held-plain | 20 | 20 | 20 | 60 | 60 | True |
| Q3 | completion | 20 | 18 | 20 | 60 | 0 | True |
| Q3 | plain | 20 | 20 | 20 | 60 | 60 | True |
| Q3 | prefix | 20 | 20 | 20 | 60 | 60 | True |
| Q3 | held-plain | 20 | 20 | 20 | 60 | 60 | True |
| N2 | completion | 15 | 2 | 7 | 53 | 0 | False |
| N2 | plain | 20 | 11 | 20 | 60 | 60 | False |
| N2 | prefix | 20 | 18 | 20 | 60 | 60 | True |
| N2 | held-prefix | 20 | 19 | 20 | 60 | 60 | True |
| DS | completion | 20 | 6 | 16 | 60 | 0 | False |
| DS | plain | 0 | 0 | 0 | 0 | 0 | False |
| DS | prefix | 20 | 13 | 15 | 60 | 0 | False |
| DS | held-plain | 0 | 0 | 0 | 0 | 0 | False |


| Model | Format | Setup-s | Wall-s | Peak-GiB | Generated-tokens | Whole/2700 |
|---|---|---|---|---|---|---|
| Q7 | nf4 | 18.17646 | 135.51522 | 5.943 | 5987 | 2700 |
| Q3 | bf16 | 15.3431 | 78.33167 | 6.018 | 6705 | 2700 |
| N2 | bf16 | 15.44982 | 124.84798 | 4.058 | 14549 | 2679 |
| DS | bf16 | 19.39206 | 70.49308 | 3.046 | 21600 | 0 |

## Prespecified primary effects

Code is correct alignment minus reversed alignment on changed inputs. Utility is the precision difference between model distribution shift and the old local-disagreement probe at 4/16. Units are percentage points. Intervals are descriptive 95% percentile owner bootstraps (10,000 draws). Sign tails are exact per cohort.

| Model | Group | Claim | Owners | Gate | Delta | Low | High | Tail | Pass |
|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | code | 12 | True | +3.12 | -2.08 | +9.38 | 0.5 | False |
| Q7 | A | utility | 12 | True | +9.64 | +4.39 | +14.99 | 0.0078125 | False |
| Q7 | B | code | 18 | True | +2.78 | -7.64 | +17.36 | 0.8515625 | False |
| Q7 | B | utility | 18 | True | -3.47 | -11.06 | +3.57 | 0.38671875 | False |
| Q7 | AB | code | 30 | True | +2.92 | -3.75 | +11.67 | – | – |
| Q7 | AB | utility | 30 | True | +1.77 | -3.92 | +6.91 | – | – |
| Q3 | A | code | 12 | True | +0.00 | -9.38 | +7.29 | 1.0 | False |
| Q3 | A | utility | 12 | True | -0.78 | -10.74 | +9.11 | 0.876953125 | False |
| Q3 | B | code | 18 | True | +4.86 | -0.69 | +12.50 | 0.265625 | False |
| Q3 | B | utility | 18 | True | -10.41 | -18.69 | -2.22 | 0.02490234375 | False |
| Q3 | AB | code | 30 | True | +2.92 | -2.08 | +7.92 | – | – |
| Q3 | AB | utility | 30 | True | -6.56 | -13.22 | -0.14 | – | – |
| N2 | A | code | 12 | True | -8.33 | -17.71 | -1.04 | 0.15625 | False |
| N2 | A | utility | 12 | True | -4.95 | -12.58 | +2.75 | 0.244140625 | False |
| N2 | B | code | 18 | True | +9.72 | +0.00 | +20.83 | 0.130859375 | False |
| N2 | B | utility | 18 | True | -7.64 | -15.31 | -0.46 | 0.0703125 | False |
| N2 | AB | code | 30 | True | +2.50 | -5.00 | +10.83 | – | – |
| N2 | AB | utility | 30 | True | -6.56 | -12.04 | -1.12 | – | – |
| DS | A | code | 12 | False | +0.00 | +0.00 | +0.00 | 1.0 | False |
| DS | A | utility | 12 | False | -2.86 | -13.67 | +7.14 | 0.6171875 | False |
| DS | B | code | 18 | False | +0.00 | +0.00 | +0.00 | 1.0 | False |
| DS | B | utility | 18 | False | -4.86 | -12.41 | +1.98 | 0.22900390625 | False |
| DS | AB | code | 30 | False | +0.00 | +0.00 | +0.00 | – | – |
| DS | AB | utility | 30 | False | -4.06 | -10.15 | +1.65 | – | – |

## Matched 2 × 2 calls

N blocks, 4N calls each view. Before and After are correct integer counts out of 2N per version. Live and Silent count answer changes when a change is required and when it is not. Both, Reverse, Stable, All are exact live pairs, reversed live pairs, correct stable pairs and correct quartets. Pick is expected correct selections out of N choosing one input. Invalid answers count as errors. The blinded prediction is reused on both versions. The two neighbor controls are model-independent.

| Model | Group | View | N | Invalid | Before | After | Live | Silent | Both | Reverse | Stable | All | Pick |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | full | 48 | 0 | 25 | 29 | 11 | 17 | 2 | 0 | 11 | 1 | 21.0 |
| Q7 | A | anon | 48 | 0 | 20 | 17 | 13 | 12 | 1 | 1 | 7 | 1 | 23.0 |
| Q7 | A | shuffle | 48 | 0 | 24 | 27 | 14 | 20 | 1 | 0 | 11 | 1 | 22.0 |
| Q7 | A | blind | 48 | 0 | 14 | 9 | 0 | 0 | 0 | 0 | 6 | 0 | 24.0 |
| kNN | A | input | 48 | 0 | 22 | 25 | 0 | 0 | 0 | 0 | 13 | 0 | 26.0 |
| kNN | A | static | 48 | 0 | 26 | 12 | 34 | 31 | 2 | 2 | 6 | 0 | 26.5 |
| Q7 | B | full | 72 | 0 | 51 | 27 | 32 | 26 | 5 | 0 | 19 | 1 | 35.0 |
| Q7 | B | anon | 72 | 0 | 40 | 21 | 39 | 39 | 5 | 0 | 9 | 0 | 41.0 |
| Q7 | B | shuffle | 72 | 0 | 45 | 21 | 26 | 29 | 3 | 0 | 13 | 1 | 29.0 |
| Q7 | B | blind | 72 | 0 | 32 | 22 | 0 | 0 | 0 | 0 | 17 | 0 | 36.0 |
| kNN | B | input | 72 | 0 | 42 | 27 | 0 | 0 | 0 | 0 | 21 | 0 | 42.0 |
| kNN | B | static | 72 | 0 | 46 | 27 | 46 | 39 | 2 | 1 | 11 | 2 | 40.5 |
| Q7 | AB | full | 120 | 0 | 76 | 56 | 43 | 43 | 7 | 0 | 30 | 2 | 56.0 |
| Q7 | AB | anon | 120 | 0 | 60 | 38 | 52 | 51 | 6 | 1 | 16 | 1 | 64.0 |
| Q7 | AB | shuffle | 120 | 0 | 69 | 48 | 40 | 49 | 4 | 0 | 24 | 2 | 51.0 |
| Q7 | AB | blind | 120 | 0 | 46 | 31 | 0 | 0 | 0 | 0 | 23 | 0 | 60.0 |
| kNN | AB | input | 120 | 0 | 64 | 52 | 0 | 0 | 0 | 0 | 34 | 0 | 68.0 |
| kNN | AB | static | 120 | 0 | 72 | 39 | 80 | 70 | 4 | 3 | 17 | 2 | 67.0 |
| Q3 | A | full | 48 | 0 | 17 | 9 | 14 | 15 | 0 | 1 | 7 | 0 | 28.0 |
| Q3 | A | anon | 48 | 0 | 11 | 8 | 19 | 17 | 0 | 1 | 5 | 0 | 22.0 |
| Q3 | A | shuffle | 48 | 0 | 17 | 12 | 17 | 14 | 0 | 0 | 7 | 0 | 28.0 |
| Q3 | A | blind | 48 | 0 | 4 | 12 | 0 | 0 | 0 | 0 | 3 | 0 | 24.0 |
| Q3 | B | full | 72 | 0 | 22 | 13 | 21 | 22 | 1 | 0 | 5 | 0 | 34.0 |
| Q3 | B | anon | 72 | 0 | 12 | 14 | 19 | 23 | 1 | 0 | 4 | 0 | 40.0 |
| Q3 | B | shuffle | 72 | 0 | 24 | 16 | 12 | 18 | 0 | 0 | 7 | 0 | 38.0 |
| Q3 | B | blind | 72 | 0 | 20 | 20 | 0 | 0 | 0 | 0 | 11 | 0 | 36.0 |
| Q3 | AB | full | 120 | 0 | 39 | 22 | 35 | 37 | 1 | 1 | 12 | 0 | 62.0 |
| Q3 | AB | anon | 120 | 0 | 23 | 22 | 38 | 40 | 1 | 1 | 9 | 0 | 62.0 |
| Q3 | AB | shuffle | 120 | 0 | 41 | 28 | 29 | 32 | 0 | 0 | 14 | 0 | 66.0 |
| Q3 | AB | blind | 120 | 0 | 24 | 32 | 0 | 0 | 0 | 0 | 14 | 0 | 60.0 |
| N2 | A | full | 48 | 0 | 16 | 16 | 21 | 15 | 0 | 2 | 7 | 0 | 19.0 |
| N2 | A | anon | 48 | 0 | 18 | 21 | 18 | 14 | 2 | 0 | 6 | 1 | 21.0 |
| N2 | A | shuffle | 48 | 0 | 16 | 17 | 20 | 17 | 0 | 2 | 8 | 0 | 22.0 |
| N2 | A | blind | 48 | 0 | 6 | 8 | 0 | 0 | 0 | 0 | 5 | 0 | 24.0 |
| N2 | B | full | 72 | 0 | 29 | 25 | 37 | 37 | 6 | 0 | 7 | 2 | 45.0 |
| N2 | B | anon | 72 | 0 | 34 | 21 | 19 | 25 | 2 | 0 | 10 | 0 | 46.0 |
| N2 | B | shuffle | 72 | 0 | 31 | 28 | 30 | 28 | 3 | 0 | 10 | 3 | 36.0 |
| N2 | B | blind | 72 | 0 | 16 | 12 | 0 | 0 | 0 | 0 | 10 | 0 | 36.0 |
| N2 | AB | full | 120 | 0 | 45 | 41 | 58 | 52 | 6 | 2 | 14 | 2 | 64.0 |
| N2 | AB | anon | 120 | 0 | 52 | 42 | 37 | 39 | 4 | 0 | 16 | 1 | 67.0 |
| N2 | AB | shuffle | 120 | 0 | 47 | 45 | 50 | 45 | 3 | 2 | 18 | 3 | 58.0 |
| N2 | AB | blind | 120 | 0 | 22 | 20 | 0 | 0 | 0 | 0 | 15 | 0 | 60.0 |
| DS | A | full | 48 | 192 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 25.0 |
| DS | A | anon | 48 | 192 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19.0 |
| DS | A | shuffle | 48 | 192 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 21.0 |
| DS | A | blind | 48 | 192 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 24.0 |
| DS | B | full | 72 | 288 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 38.0 |
| DS | B | anon | 72 | 288 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 34.0 |
| DS | B | shuffle | 72 | 288 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 36.0 |
| DS | B | blind | 72 | 288 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 36.0 |
| DS | AB | full | 120 | 480 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 63.0 |
| DS | AB | anon | 120 | 480 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 53.0 |
| DS | AB | shuffle | 120 | 480 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 57.0 |
| DS | AB | blind | 120 | 480 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 60.0 |

### Renaming the local variables

Flip counts distinct valid outputs, Loss and Win count changes of correctness, Both counts answers correct in both versions of the naming scheme.

| Model | Group | Calls | Flip | Loss | Win | Both |
|---|---|---|---|---|---|---|
| Q7 | A | 192 | 75 | 22 | 5 | 32 |
| Q7 | AB | 480 | 196 | 48 | 14 | 84 |
| Q7 | B | 288 | 121 | 26 | 9 | 52 |
| Q3 | A | 192 | 64 | 10 | 3 | 16 |
| Q3 | AB | 480 | 156 | 23 | 7 | 38 |
| Q3 | B | 288 | 92 | 13 | 4 | 22 |
| N2 | A | 192 | 61 | 6 | 13 | 26 |
| N2 | AB | 480 | 178 | 28 | 36 | 58 |
| N2 | B | 288 | 117 | 22 | 23 | 32 |
| DS | A | 192 | 0 | 0 | 0 | 0 |
| DS | AB | 480 | 0 | 0 | 0 | 0 |
| DS | B | 288 | 0 | 0 | 0 | 0 |

## Change alerts on the extra pool

An alert requires two valid different integers. Invalid pairs yield no alert. FNR and FPR use true changed and stable inputs as denominators. Exact requires both returned integers to be right. These are behavior changes, not defect labels.

| Model | Group | TP | FN | FP | TN | Invalid | Exact | FNR | FPR |
|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | 57 | 88 | 8 | 39 | 0 | 22 | 60.69% | 17.02% |
| Q7 | AB | 159 | 216 | 33 | 72 | 0 | 44 | 57.60% | 31.43% |
| Q7 | B | 102 | 128 | 25 | 33 | 0 | 22 | 55.65% | 43.10% |
| Q3 | A | 49 | 96 | 16 | 31 | 0 | 6 | 66.21% | 34.04% |
| Q3 | AB | 116 | 259 | 32 | 73 | 0 | 17 | 69.07% | 30.48% |
| Q3 | B | 67 | 163 | 16 | 42 | 0 | 11 | 70.87% | 27.59% |
| N2 | A | 45 | 100 | 12 | 35 | 0 | 12 | 68.97% | 25.53% |
| N2 | AB | 162 | 213 | 34 | 71 | 0 | 26 | 56.80% | 32.38% |
| N2 | B | 117 | 113 | 22 | 36 | 0 | 14 | 49.13% | 37.93% |
| DS | A | 0 | 145 | 0 | 47 | 192 | 0 | 100.00% | 0.00% |
| DS | AB | 0 | 375 | 0 | 105 | 480 | 0 | 100.00% | 0.00% |
| DS | B | 0 | 230 | 0 | 58 | 288 | 0 | 100.00% | 0.00% |

## Captured changed returns by project budget

Expected counts across groups under uniform cutoff ties. The first six baselines are common to all models. Alert ranks integer switches ahead of non-switches. Shift ranks by digit plus other-token distribution change.

| Model | Group | Selector | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|---|---|
| Q7 | A | alert | 9.602 | 19.204 | 38.616 | 75.160 | 145.000 |
| shared | A | coverage | 9.125 | 18.250 | 36.333 | 72.500 | 145.000 |
| shared | A | input | 9.300 | 18.600 | 37.200 | 74.133 | 145.000 |
| shared | A | local | 9.344 | 18.687 | 37.375 | 75.178 | 145.000 |
| shared | A | magnitude | 8.396 | 18.292 | 37.917 | 76.000 | 145.000 |
| shared | A | random | 9.062 | 18.125 | 36.250 | 72.500 | 145.000 |
| Q7 | A | shift | 10.000 | 22.000 | 42.000 | 75.000 | 145.000 |
| shared | A | static | 10.451 | 20.152 | 40.553 | 76.384 | 145.000 |
| Q7 | AB | alert | 23.514 | 47.029 | 94.432 | 188.905 | 375.000 |
| shared | AB | coverage | 23.562 | 47.125 | 94.083 | 189.182 | 375.000 |
| shared | AB | input | 24.383 | 48.767 | 96.998 | 190.151 | 375.000 |
| shared | AB | local | 24.885 | 49.547 | 98.872 | 198.636 | 375.000 |
| shared | AB | magnitude | 23.396 | 50.292 | 98.250 | 197.667 | 375.000 |
| shared | AB | random | 23.438 | 46.875 | 93.750 | 187.500 | 375.000 |
| Q7 | AB | shift | 25.000 | 52.000 | 101.000 | 192.000 | 375.000 |
| shared | AB | static | 25.665 | 50.580 | 100.077 | 195.289 | 375.000 |
| Q7 | B | alert | 13.913 | 27.825 | 55.816 | 113.745 | 230.000 |
| shared | B | coverage | 14.438 | 28.875 | 57.750 | 116.682 | 230.000 |
| shared | B | input | 15.083 | 30.167 | 59.798 | 116.018 | 230.000 |
| shared | B | local | 15.541 | 30.860 | 61.498 | 123.458 | 230.000 |
| shared | B | magnitude | 15.000 | 32.000 | 60.333 | 121.667 | 230.000 |
| shared | B | random | 14.375 | 28.750 | 57.500 | 115.000 | 230.000 |
| Q7 | B | shift | 15.000 | 30.000 | 59.000 | 117.000 | 230.000 |
| shared | B | static | 15.214 | 30.429 | 59.524 | 118.905 | 230.000 |
| Q3 | A | alert | 9.021 | 17.775 | 35.473 | 71.725 | 145.000 |
| Q3 | A | shift | 11.000 | 18.000 | 37.000 | 76.000 | 145.000 |
| Q3 | AB | alert | 24.083 | 46.765 | 92.434 | 186.274 | 375.000 |
| Q3 | AB | shift | 24.000 | 44.000 | 91.000 | 191.000 | 375.000 |
| Q3 | B | alert | 15.062 | 28.991 | 56.961 | 114.549 | 230.000 |
| Q3 | B | shift | 13.000 | 26.000 | 54.000 | 115.000 | 230.000 |
| N2 | A | alert | 9.202 | 18.203 | 36.723 | 73.090 | 145.000 |
| N2 | A | shift | 9.000 | 17.000 | 35.000 | 72.000 | 145.000 |
| N2 | AB | alert | 24.161 | 47.722 | 95.195 | 188.886 | 375.000 |
| N2 | AB | shift | 22.000 | 44.000 | 91.000 | 187.000 | 375.000 |
| N2 | B | alert | 14.959 | 29.519 | 58.472 | 115.796 | 230.000 |
| N2 | B | shift | 13.000 | 27.000 | 56.000 | 115.000 | 230.000 |
| DS | A | alert | 9.062 | 18.125 | 36.250 | 72.500 | 145.000 |
| DS | A | shift | 10.000 | 18.000 | 36.000 | 73.000 | 145.000 |
| DS | AB | alert | 23.438 | 46.875 | 93.750 | 187.500 | 375.000 |
| DS | AB | shift | 26.000 | 47.000 | 94.000 | 189.000 | 375.000 |
| DS | B | alert | 14.375 | 28.750 | 57.500 | 115.000 | 230.000 |
| DS | B | shift | 16.000 | 29.000 | 58.000 | 116.000 | 230.000 |

## Additional project coverage after scoring

All 30 projects have at least one changed return in this pool. The metric is the expected number of projects with at least one hit. This follow-up was added after primary scoring. Counts reflect uniform ties. The [portable audit](budget.py) uses no external packages.

| Selector | Hits/120 | Precision | Recall | Projects/30 |
|---|---|---|---|---|
| uniform | 93.750 | 78.12% | 25.00% | 28.529 |
| DS | 94.000 | 78.33% | 25.07% | 28.000 |
| N2 | 91.000 | 75.83% | 24.27% | 28.000 |
| Q3 | 91.000 | 75.83% | 24.27% | 29.000 |
| Q7 | 101.000 | 84.17% | 26.93% | 29.000 |
| coverage | 94.083 | 78.40% | 25.09% | 28.317 |
| input | 96.998 | 80.83% | 25.87% | 28.000 |
| local | 98.872 | 82.39% | 26.37% | 28.561 |
| magnitude | 98.250 | 81.88% | 26.20% | 28.728 |
| static | 100.077 | 83.40% | 26.69% | 29.000 |

## Family sensitivity on the combined set

Within and leave-one-family-out differences of code alignment and policy precision versus the local probe in percentage points. A single project within a family is anecdotal.

| Model | Family | Projects | Code-within | Utility-within | Code-omit | Utility-omit |
|---|---|---|---|---|---|---|
| Q7 | area | 10 | -7.50 | +3.48 | +8.12 | +0.92 |
| Q7 | loot | 1 | +0.00 | +25.00 | +3.02 | +0.97 |
| Q7 | product | 3 | +4.17 | +6.03 | +2.78 | +1.30 |
| Q7 | steps | 1 | +0.00 | +18.75 | +3.02 | +1.19 |
| Q7 | trade | 4 | +21.88 | -0.14 | +0.00 | +2.07 |
| Q7 | trades | 6 | +6.25 | -0.20 | +2.08 | +2.27 |
| Q7 | water | 4 | +6.25 | -14.58 | +2.40 | +4.29 |
| Q7 | wiggle | 1 | +0.00 | +16.67 | +3.02 | +1.26 |
| Q3 | area | 10 | -2.50 | -4.02 | +5.62 | -7.83 |
| Q3 | loot | 1 | +0.00 | +25.00 | +3.02 | -7.65 |
| Q3 | product | 3 | +4.17 | -18.97 | +2.78 | -5.18 |
| Q3 | steps | 1 | +0.00 | -6.25 | +3.02 | -6.57 |
| Q3 | trade | 4 | +18.75 | -12.64 | +0.48 | -5.63 |
| Q3 | trades | 6 | +0.00 | -4.37 | +3.65 | -7.11 |
| Q3 | water | 4 | +6.25 | -14.58 | +2.40 | -5.33 |
| Q3 | wiggle | 1 | +0.00 | +16.67 | +3.02 | -7.36 |
| N2 | area | 10 | +5.00 | -4.02 | +1.25 | -7.83 |
| N2 | loot | 1 | +0.00 | -25.00 | +2.59 | -5.92 |
| N2 | product | 3 | -4.17 | +6.03 | +3.24 | -7.96 |
| N2 | steps | 1 | -12.50 | -6.25 | +3.02 | -6.57 |
| N2 | trade | 4 | +15.62 | -12.64 | +0.48 | -5.63 |
| N2 | trades | 6 | +10.42 | -4.37 | +0.52 | -7.11 |
| N2 | water | 4 | -6.25 | -20.83 | +3.85 | -4.36 |
| N2 | wiggle | 1 | -50.00 | +16.67 | +4.31 | -7.36 |
| DS | area | 10 | +0.00 | +3.48 | +0.00 | -7.83 |
| DS | loot | 1 | +0.00 | +0.00 | +0.00 | -4.20 |
| DS | product | 3 | +0.00 | -2.31 | +0.00 | -4.26 |
| DS | steps | 1 | +0.00 | +18.75 | +0.00 | -4.85 |
| DS | trade | 4 | +0.00 | -12.64 | +0.00 | -2.74 |
| DS | trades | 6 | +0.00 | -8.53 | +0.00 | -2.94 |
| DS | water | 4 | +0.00 | -14.58 | +0.00 | -2.44 |
| DS | wiggle | 1 | +0.00 | -8.33 | +0.00 | -3.91 |

[Machine-readable results](results.json) · [Timing replay](cost-results.json) · [All cases](CASES.md) · [How to reproduce](REPRODUCE.md)
