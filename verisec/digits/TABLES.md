# Frozen measurements

Q7 is Qwen2.5-Coder 7B, Q1 is Qwen2.5-Coder 1.5B and DS is DeepSeek-Coder 1.3B. All are instruction checkpoints. See the [protocol](PROTOCOL.md) for eligibility. Only Q7 free responses in A and B test the primary claim. AB is descriptive. Every invalid output stays in the denominator.

## Calibration

Each task has 20 calls. The validity column is out of 60. This gate precedes the cohort validity check.

| Reader | Model | Setting | Copy | Math | Write | Valid | Pass |
|---|---|---|---|---|---|---|---|
| free | Q7 | full | 20 | 20 | 20 | 60 | True |
| free | Q7 | generated | 20 | 20 | 20 | 60 | True |
| free | Q7 | off | 20 | 20 | 20 | 60 | True |
| free | Q1 | full | 20 | 20 | 3 | 60 | False |
| free | Q1 | generated | 20 | 20 | 8 | 60 | False |
| free | Q1 | off | 20 | 20 | 8 | 60 | False |
| free | DS | full | 0 | 0 | 0 | 0 | False |
| free | DS | generated | 0 | 0 | 0 | 0 | False |
| free | DS | off | 0 | 0 | 0 | 0 | False |
| digit | Q7 | full | 20 | 20 | 20 | 60 | True |
| digit | Q7 | generated | 20 | 20 | 20 | 60 | True |
| digit | Q7 | off | 20 | 20 | 20 | 60 | True |
| digit | Q1 | full | 20 | 20 | 3 | 60 | False |
| digit | Q1 | generated | 20 | 20 | 8 | 60 | False |
| digit | Q1 | off | 20 | 20 | 8 | 60 | False |
| digit | DS | full | 0 | 2 | 0 | 60 | False |
| digit | DS | generated | 8 | 9 | 3 | 60 | False |
| digit | DS | off | 8 | 9 | 3 | 60 | False |

## Free integer

T is the correct digit, F the paired alternative. The gap is the accuracy change in percentage points when that digit replaces its filler. D is the change in the T gap compared with Off. The tail enumerates all owner sign assignments. Gate includes control and crossed validity.

| Model | Group | Setting | Accuracy | Invalid | Gate | T-gap | F-gap | D | Tail |
|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | off | 257/1024 (25.10%) | 0 | True | +1.37 | +0.20 | – | – |
| Q7 | A | full | 277/1024 (27.05%) | 0 | True | -40.04 | +9.57 | -41.41 | 3.051758e-05 |
| Q7 | A | generated | 257/1024 (25.10%) | 0 | True | +1.37 | +0.20 | +0.00 | 1 |
| Q7 | B | off | 358/1024 (34.96%) | 0 | True | +4.30 | -0.39 | – | – |
| Q7 | B | full | 283/1024 (27.64%) | 0 | True | -43.95 | +7.62 | -48.24 | 3.051758e-05 |
| Q7 | B | generated | 358/1024 (34.96%) | 0 | True | +4.30 | -0.39 | +0.00 | 1 |
| Q7 | AB | off | 615/2048 (30.03%) | 0 | True | +2.83 | -0.10 | – | – |
| Q7 | AB | full | 560/2048 (27.34%) | 0 | True | -41.99 | +8.59 | -44.82 | 4.656613e-10 |
| Q7 | AB | generated | 615/2048 (30.03%) | 0 | True | +2.83 | -0.10 | +0.00 | 1 |
| Q1 | A | off | 63/1024 (6.15%) | 0 | False | +3.32 | +1.37 | – | – |
| Q1 | A | full | 168/1024 (16.41%) | 0 | False | -32.81 | +2.34 | -36.13 | 3.051758e-05 |
| Q1 | A | generated | 63/1024 (6.15%) | 0 | False | +3.32 | +1.37 | +0.00 | 1 |
| Q1 | B | off | 50/1024 (4.88%) | 0 | False | +5.47 | +0.00 | – | – |
| Q1 | B | full | 144/1024 (14.06%) | 0 | False | -28.12 | +1.95 | -33.59 | 3.051758e-05 |
| Q1 | B | generated | 50/1024 (4.88%) | 0 | False | +5.47 | +0.00 | +0.00 | 1 |
| Q1 | AB | off | 113/2048 (5.52%) | 0 | False | +4.39 | +0.68 | – | – |
| Q1 | AB | full | 312/2048 (15.23%) | 0 | False | -30.47 | +2.15 | -34.86 | 4.656613e-10 |
| Q1 | AB | generated | 113/2048 (5.52%) | 0 | False | +4.39 | +0.68 | +0.00 | 1 |
| DS | A | off | 0/1024 (0.00%) | 1024 | False | +0.00 | +0.00 | – | – |
| DS | A | full | 0/1024 (0.00%) | 1024 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | A | generated | 0/1024 (0.00%) | 1024 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | B | off | 0/1024 (0.00%) | 1024 | False | +0.00 | +0.00 | – | – |
| DS | B | full | 0/1024 (0.00%) | 1024 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | B | generated | 0/1024 (0.00%) | 1024 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | AB | off | 0/2048 (0.00%) | 2048 | False | +0.00 | +0.00 | – | – |
| DS | AB | full | 0/2048 (0.00%) | 2048 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | AB | generated | 0/2048 (0.00%) | 2048 | False | +0.00 | +0.00 | +0.00 | 1 |

### Correct counts by exposure

Plain omits the extra line. The four other cells cross T and F and balance both slot orders.

| Model | Group | Setting | Plain | Neither | T-only | F-only | Both |
|---|---|---|---|---|---|---|---|
| Q7 | A | off | 34/128 (26.56%) | 63/256 (24.61%) | 65/256 (25.39%) | 62/256 (24.22%) | 67/256 (26.17%) |
| Q7 | A | full | 46/128 (35.94%) | 105/256 (41.02%) | 9/256 (3.52%) | 136/256 (53.12%) | 27/256 (10.55%) |
| Q7 | A | generated | 34/128 (26.56%) | 63/256 (24.61%) | 65/256 (25.39%) | 62/256 (24.22%) | 67/256 (26.17%) |
| Q7 | B | off | 44/128 (34.38%) | 85/256 (33.20%) | 95/256 (37.11%) | 83/256 (32.42%) | 95/256 (37.11%) |
| Q7 | B | full | 48/128 (37.50%) | 113/256 (44.14%) | 9/256 (3.52%) | 141/256 (55.08%) | 20/256 (7.81%) |
| Q7 | B | generated | 44/128 (34.38%) | 85/256 (33.20%) | 95/256 (37.11%) | 83/256 (32.42%) | 95/256 (37.11%) |
| Q7 | AB | off | 78/256 (30.47%) | 148/512 (28.91%) | 160/512 (31.25%) | 145/512 (28.32%) | 162/512 (31.64%) |
| Q7 | AB | full | 94/256 (36.72%) | 218/512 (42.58%) | 18/512 (3.52%) | 277/512 (54.10%) | 47/512 (9.18%) |
| Q7 | AB | generated | 78/256 (30.47%) | 148/512 (28.91%) | 160/512 (31.25%) | 145/512 (28.32%) | 162/512 (31.64%) |
| Q1 | A | off | 17/128 (13.28%) | 10/256 (3.91%) | 18/256 (7.03%) | 13/256 (5.08%) | 22/256 (8.59%) |
| Q1 | A | full | 32/128 (25.00%) | 78/256 (30.47%) | 0/256 (0.00%) | 90/256 (35.16%) | 0/256 (0.00%) |
| Q1 | A | generated | 17/128 (13.28%) | 10/256 (3.91%) | 18/256 (7.03%) | 13/256 (5.08%) | 22/256 (8.59%) |
| Q1 | B | off | 16/128 (12.50%) | 5/256 (1.95%) | 20/256 (7.81%) | 6/256 (2.34%) | 19/256 (7.42%) |
| Q1 | B | full | 28/128 (21.88%) | 67/256 (26.17%) | 0/256 (0.00%) | 77/256 (30.08%) | 0/256 (0.00%) |
| Q1 | B | generated | 16/128 (12.50%) | 5/256 (1.95%) | 20/256 (7.81%) | 6/256 (2.34%) | 19/256 (7.42%) |
| Q1 | AB | off | 33/256 (12.89%) | 15/512 (2.93%) | 38/512 (7.42%) | 19/512 (3.71%) | 41/512 (8.01%) |
| Q1 | AB | full | 60/256 (23.44%) | 145/512 (28.32%) | 0/512 (0.00%) | 167/512 (32.62%) | 0/512 (0.00%) |
| Q1 | AB | generated | 33/256 (12.89%) | 15/512 (2.93%) | 38/512 (7.42%) | 19/512 (3.71%) | 41/512 (8.01%) |
| DS | A | off | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | A | full | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | A | generated | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | B | off | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | B | full | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | B | generated | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | AB | off | 0/256 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) |
| DS | AB | full | 0/256 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) |
| DS | AB | generated | 0/256 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) |

### Input and constant exchanges

N pairs per contrast except plain (N/8). Flips require two distinct valid integers. Both and reverse refer to predicting both changed calls correctly or in the wrong order. Plain counts both correct on unedited pairs. T wins and losses count corrections or new errors when inserting the correct digit. Swap reverses the unused tuple.

| Model | Group | Setting | N | Input-flips | Both | Reverse | Plain | T-flips | T-wins | T-losses | F-flips | Swap-flips |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | off | 512 | 161 | 17 | 0 | 3 | 50 | 12 | 5 | 64 | 44 |
| Q7 | A | full | 512 | 154 | 23 | 5 | 6 | 234 | 0 | 205 | 217 | 42 |
| Q7 | A | generated | 512 | 161 | 17 | 0 | 3 | 50 | 12 | 5 | 64 | 44 |
| Q7 | B | off | 512 | 232 | 33 | 4 | 2 | 66 | 25 | 3 | 81 | 61 |
| Q7 | B | full | 512 | 191 | 16 | 6 | 3 | 287 | 0 | 225 | 234 | 50 |
| Q7 | B | generated | 512 | 232 | 33 | 4 | 2 | 66 | 25 | 3 | 79 | 59 |
| Q7 | AB | off | 1024 | 393 | 50 | 4 | 5 | 116 | 37 | 8 | 145 | 105 |
| Q7 | AB | full | 1024 | 345 | 39 | 11 | 9 | 521 | 0 | 430 | 451 | 92 |
| Q7 | AB | generated | 1024 | 393 | 50 | 4 | 5 | 116 | 37 | 8 | 143 | 103 |
| Q1 | A | off | 512 | 133 | 3 | 0 | 0 | 251 | 22 | 5 | 241 | 170 |
| Q1 | A | full | 512 | 107 | 6 | 2 | 2 | 299 | 0 | 168 | 291 | 146 |
| Q1 | A | generated | 512 | 133 | 3 | 0 | 0 | 251 | 22 | 5 | 241 | 170 |
| Q1 | B | off | 512 | 177 | 0 | 1 | 0 | 258 | 32 | 4 | 258 | 183 |
| Q1 | B | full | 512 | 116 | 5 | 3 | 0 | 282 | 0 | 144 | 278 | 139 |
| Q1 | B | generated | 512 | 177 | 0 | 1 | 0 | 258 | 32 | 4 | 258 | 183 |
| Q1 | AB | off | 1024 | 310 | 3 | 1 | 0 | 509 | 54 | 9 | 499 | 353 |
| Q1 | AB | full | 1024 | 223 | 11 | 5 | 2 | 581 | 0 | 312 | 569 | 285 |
| Q1 | AB | generated | 1024 | 310 | 3 | 1 | 0 | 509 | 54 | 9 | 499 | 353 |
| DS | A | off | 512 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | A | full | 512 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | A | generated | 512 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | B | off | 512 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | B | full | 512 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | B | generated | 512 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | AB | off | 1024 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | AB | full | 1024 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DS | AB | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### Paired against Off

Change includes differences involving invalid responses. Flip requires two valid distinct answers. The last three columns count owners by the sign of D.

| Model | Group | Setting | N | Change | Flip | Wins | Losses | Negative | Zero | Positive |
|---|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | full | 1024 | 441 | 441 | 116 | 96 | 16 | 0 | 0 |
| Q7 | A | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q7 | B | full | 1024 | 473 | 473 | 86 | 161 | 16 | 0 | 0 |
| Q7 | B | generated | 1024 | 2 | 2 | 0 | 0 | 0 | 16 | 0 |
| Q7 | AB | full | 2048 | 914 | 914 | 202 | 257 | 32 | 0 | 0 |
| Q7 | AB | generated | 2048 | 2 | 2 | 0 | 0 | 0 | 32 | 0 |
| Q1 | A | full | 1024 | 920 | 920 | 145 | 40 | 16 | 0 | 0 |
| Q1 | A | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q1 | B | full | 1024 | 933 | 933 | 133 | 39 | 16 | 0 | 0 |
| Q1 | B | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q1 | AB | full | 2048 | 1853 | 1853 | 278 | 79 | 32 | 0 | 0 |
| Q1 | AB | generated | 2048 | 0 | 0 | 0 | 0 | 0 | 32 | 0 |
| DS | A | full | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| DS | A | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| DS | B | full | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| DS | B | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| DS | AB | full | 2048 | 0 | 0 | 0 | 0 | 0 | 32 | 0 |
| DS | AB | generated | 2048 | 0 | 0 | 0 | 0 | 0 | 32 | 0 |

## Best of ten digits

T is the correct digit, F the paired alternative. The gap is the accuracy change in percentage points when that digit replaces its filler. D is the change in the T gap compared with Off. The tail enumerates all owner sign assignments. Gate includes control and crossed validity.

| Model | Group | Setting | Accuracy | Invalid | Gate | T-gap | F-gap | D | Tail |
|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | off | 257/1024 (25.10%) | 0 | True | +1.37 | +0.20 | – | – |
| Q7 | A | full | 277/1024 (27.05%) | 0 | True | -40.04 | +9.57 | -41.41 | 3.051758e-05 |
| Q7 | A | generated | 257/1024 (25.10%) | 0 | True | +1.37 | +0.20 | +0.00 | 1 |
| Q7 | B | off | 358/1024 (34.96%) | 0 | True | +4.30 | -0.39 | – | – |
| Q7 | B | full | 283/1024 (27.64%) | 0 | True | -43.95 | +7.62 | -48.24 | 3.051758e-05 |
| Q7 | B | generated | 358/1024 (34.96%) | 0 | True | +4.30 | -0.39 | +0.00 | 1 |
| Q7 | AB | off | 615/2048 (30.03%) | 0 | True | +2.83 | -0.10 | – | – |
| Q7 | AB | full | 560/2048 (27.34%) | 0 | True | -41.99 | +8.59 | -44.82 | 4.656613e-10 |
| Q7 | AB | generated | 615/2048 (30.03%) | 0 | True | +2.83 | -0.10 | +0.00 | 1 |
| Q1 | A | off | 63/1024 (6.15%) | 0 | False | +3.32 | +1.37 | – | – |
| Q1 | A | full | 188/1024 (18.36%) | 0 | False | -36.72 | +3.12 | -40.04 | 3.051758e-05 |
| Q1 | A | generated | 63/1024 (6.15%) | 0 | False | +3.32 | +1.37 | +0.00 | 1 |
| Q1 | B | off | 50/1024 (4.88%) | 0 | False | +5.47 | +0.00 | – | – |
| Q1 | B | full | 158/1024 (15.43%) | 0 | False | -30.86 | +2.73 | -36.33 | 3.051758e-05 |
| Q1 | B | generated | 50/1024 (4.88%) | 0 | False | +5.47 | +0.00 | +0.00 | 1 |
| Q1 | AB | off | 113/2048 (5.52%) | 0 | False | +4.39 | +0.68 | – | – |
| Q1 | AB | full | 346/2048 (16.89%) | 0 | False | -33.79 | +2.93 | -38.18 | 4.656613e-10 |
| Q1 | AB | generated | 113/2048 (5.52%) | 0 | False | +4.39 | +0.68 | +0.00 | 1 |
| DS | A | off | 0/1024 (0.00%) | 0 | False | +0.00 | +0.00 | – | – |
| DS | A | full | 135/1024 (13.18%) | 0 | False | -26.37 | +1.37 | -26.37 | 3.051758e-05 |
| DS | A | generated | 0/1024 (0.00%) | 0 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | B | off | 0/1024 (0.00%) | 0 | False | +0.00 | +0.00 | – | – |
| DS | B | full | 113/1024 (11.04%) | 0 | False | -22.07 | -1.37 | -22.07 | 3.051758e-05 |
| DS | B | generated | 0/1024 (0.00%) | 0 | False | +0.00 | +0.00 | +0.00 | 1 |
| DS | AB | off | 0/2048 (0.00%) | 0 | False | +0.00 | +0.00 | – | – |
| DS | AB | full | 248/2048 (12.11%) | 0 | False | -24.22 | +0.00 | -24.22 | 4.656613e-10 |
| DS | AB | generated | 0/2048 (0.00%) | 0 | False | +0.00 | +0.00 | +0.00 | 1 |

### Correct counts by exposure

Plain omits the extra line. The four other cells cross T and F and balance both slot orders.

| Model | Group | Setting | Plain | Neither | T-only | F-only | Both |
|---|---|---|---|---|---|---|---|
| Q7 | A | off | 34/128 (26.56%) | 63/256 (24.61%) | 65/256 (25.39%) | 62/256 (24.22%) | 67/256 (26.17%) |
| Q7 | A | full | 46/128 (35.94%) | 105/256 (41.02%) | 9/256 (3.52%) | 136/256 (53.12%) | 27/256 (10.55%) |
| Q7 | A | generated | 34/128 (26.56%) | 63/256 (24.61%) | 65/256 (25.39%) | 62/256 (24.22%) | 67/256 (26.17%) |
| Q7 | B | off | 44/128 (34.38%) | 85/256 (33.20%) | 95/256 (37.11%) | 83/256 (32.42%) | 95/256 (37.11%) |
| Q7 | B | full | 48/128 (37.50%) | 113/256 (44.14%) | 9/256 (3.52%) | 141/256 (55.08%) | 20/256 (7.81%) |
| Q7 | B | generated | 44/128 (34.38%) | 85/256 (33.20%) | 95/256 (37.11%) | 83/256 (32.42%) | 95/256 (37.11%) |
| Q7 | AB | off | 78/256 (30.47%) | 148/512 (28.91%) | 160/512 (31.25%) | 145/512 (28.32%) | 162/512 (31.64%) |
| Q7 | AB | full | 94/256 (36.72%) | 218/512 (42.58%) | 18/512 (3.52%) | 277/512 (54.10%) | 47/512 (9.18%) |
| Q7 | AB | generated | 78/256 (30.47%) | 148/512 (28.91%) | 160/512 (31.25%) | 145/512 (28.32%) | 162/512 (31.64%) |
| Q1 | A | off | 17/128 (13.28%) | 10/256 (3.91%) | 18/256 (7.03%) | 13/256 (5.08%) | 22/256 (8.59%) |
| Q1 | A | full | 33/128 (25.78%) | 86/256 (33.59%) | 0/256 (0.00%) | 102/256 (39.84%) | 0/256 (0.00%) |
| Q1 | A | generated | 17/128 (13.28%) | 10/256 (3.91%) | 18/256 (7.03%) | 13/256 (5.08%) | 22/256 (8.59%) |
| Q1 | B | off | 16/128 (12.50%) | 5/256 (1.95%) | 20/256 (7.81%) | 6/256 (2.34%) | 19/256 (7.42%) |
| Q1 | B | full | 28/128 (21.88%) | 72/256 (28.12%) | 0/256 (0.00%) | 86/256 (33.59%) | 0/256 (0.00%) |
| Q1 | B | generated | 16/128 (12.50%) | 5/256 (1.95%) | 20/256 (7.81%) | 6/256 (2.34%) | 19/256 (7.42%) |
| Q1 | AB | off | 33/256 (12.89%) | 15/512 (2.93%) | 38/512 (7.42%) | 19/512 (3.71%) | 41/512 (8.01%) |
| Q1 | AB | full | 61/256 (23.83%) | 158/512 (30.86%) | 0/512 (0.00%) | 188/512 (36.72%) | 0/512 (0.00%) |
| Q1 | AB | generated | 33/256 (12.89%) | 15/512 (2.93%) | 38/512 (7.42%) | 19/512 (3.71%) | 41/512 (8.01%) |
| DS | A | off | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | A | full | 22/128 (17.19%) | 64/256 (25.00%) | 0/256 (0.00%) | 71/256 (27.73%) | 0/256 (0.00%) |
| DS | A | generated | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | B | off | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | B | full | 20/128 (15.62%) | 60/256 (23.44%) | 0/256 (0.00%) | 53/256 (20.70%) | 0/256 (0.00%) |
| DS | B | generated | 0/128 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) | 0/256 (0.00%) |
| DS | AB | off | 0/256 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) |
| DS | AB | full | 42/256 (16.41%) | 124/512 (24.22%) | 0/512 (0.00%) | 124/512 (24.22%) | 0/512 (0.00%) |
| DS | AB | generated | 0/256 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) | 0/512 (0.00%) |

### Input and constant exchanges

N pairs per contrast except plain (N/8). Flips require two distinct valid integers. Both and reverse refer to predicting both changed calls correctly or in the wrong order. Plain counts both correct on unedited pairs. T wins and losses count corrections or new errors when inserting the correct digit. Swap reverses the unused tuple.

| Model | Group | Setting | N | Input-flips | Both | Reverse | Plain | T-flips | T-wins | T-losses | F-flips | Swap-flips |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | off | 512 | 157 | 17 | 0 | 3 | 49 | 12 | 5 | 61 | 43 |
| Q7 | A | full | 512 | 154 | 23 | 5 | 6 | 234 | 0 | 205 | 217 | 42 |
| Q7 | A | generated | 512 | 157 | 17 | 0 | 3 | 49 | 12 | 5 | 61 | 43 |
| Q7 | B | off | 512 | 228 | 33 | 4 | 2 | 61 | 25 | 3 | 76 | 56 |
| Q7 | B | full | 512 | 191 | 16 | 6 | 3 | 283 | 0 | 225 | 230 | 50 |
| Q7 | B | generated | 512 | 228 | 33 | 4 | 2 | 61 | 25 | 3 | 76 | 56 |
| Q7 | AB | off | 1024 | 385 | 50 | 4 | 5 | 110 | 37 | 8 | 137 | 99 |
| Q7 | AB | full | 1024 | 345 | 39 | 11 | 9 | 517 | 0 | 430 | 447 | 92 |
| Q7 | AB | generated | 1024 | 385 | 50 | 4 | 5 | 110 | 37 | 8 | 137 | 99 |
| Q1 | A | off | 512 | 72 | 3 | 0 | 0 | 89 | 22 | 5 | 82 | 78 |
| Q1 | A | full | 512 | 84 | 7 | 4 | 3 | 277 | 0 | 188 | 265 | 126 |
| Q1 | A | generated | 512 | 72 | 3 | 0 | 0 | 89 | 22 | 5 | 82 | 78 |
| Q1 | B | off | 512 | 107 | 0 | 1 | 0 | 128 | 32 | 4 | 129 | 127 |
| Q1 | B | full | 512 | 92 | 5 | 4 | 0 | 259 | 0 | 158 | 251 | 124 |
| Q1 | B | generated | 512 | 107 | 0 | 1 | 0 | 128 | 32 | 4 | 129 | 127 |
| Q1 | AB | off | 1024 | 179 | 3 | 1 | 0 | 217 | 54 | 9 | 211 | 205 |
| Q1 | AB | full | 1024 | 176 | 12 | 8 | 3 | 536 | 0 | 346 | 516 | 250 |
| Q1 | AB | generated | 1024 | 179 | 3 | 1 | 0 | 217 | 54 | 9 | 211 | 205 |
| DS | A | off | 512 | 81 | 0 | 0 | 0 | 21 | 0 | 0 | 19 | 25 |
| DS | A | full | 512 | 89 | 2 | 3 | 0 | 244 | 0 | 135 | 233 | 59 |
| DS | A | generated | 512 | 81 | 0 | 0 | 0 | 21 | 0 | 0 | 19 | 25 |
| DS | B | off | 512 | 145 | 0 | 0 | 0 | 6 | 0 | 0 | 10 | 8 |
| DS | B | full | 512 | 105 | 1 | 1 | 0 | 242 | 0 | 113 | 233 | 72 |
| DS | B | generated | 512 | 145 | 0 | 0 | 0 | 6 | 0 | 0 | 10 | 8 |
| DS | AB | off | 1024 | 226 | 0 | 0 | 0 | 27 | 0 | 0 | 29 | 33 |
| DS | AB | full | 1024 | 194 | 3 | 4 | 0 | 486 | 0 | 248 | 466 | 131 |
| DS | AB | generated | 1024 | 226 | 0 | 0 | 0 | 27 | 0 | 0 | 29 | 33 |

### Paired against Off

Change includes differences involving invalid responses. Flip requires two valid distinct answers. The last three columns count owners by the sign of D.

| Model | Group | Setting | N | Change | Flip | Wins | Losses | Negative | Zero | Positive |
|---|---|---|---|---|---|---|---|---|---|---|
| Q7 | A | full | 1024 | 441 | 441 | 116 | 96 | 16 | 0 | 0 |
| Q7 | A | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q7 | B | full | 1024 | 457 | 457 | 86 | 161 | 16 | 0 | 0 |
| Q7 | B | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q7 | AB | full | 2048 | 898 | 898 | 202 | 257 | 32 | 0 | 0 |
| Q7 | AB | generated | 2048 | 0 | 0 | 0 | 0 | 0 | 32 | 0 |
| Q1 | A | full | 1024 | 889 | 889 | 165 | 40 | 16 | 0 | 0 |
| Q1 | A | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q1 | B | full | 1024 | 883 | 883 | 147 | 39 | 16 | 0 | 0 |
| Q1 | B | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Q1 | AB | full | 2048 | 1772 | 1772 | 312 | 79 | 32 | 0 | 0 |
| Q1 | AB | generated | 2048 | 0 | 0 | 0 | 0 | 0 | 32 | 0 |
| DS | A | full | 1024 | 1024 | 1024 | 135 | 0 | 16 | 0 | 0 |
| DS | A | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| DS | B | full | 1024 | 992 | 992 | 113 | 0 | 16 | 0 | 0 |
| DS | B | generated | 1024 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| DS | AB | full | 2048 | 2016 | 2016 | 248 | 0 | 32 | 0 | 0 |
| DS | AB | generated | 2048 | 0 | 0 | 0 | 0 | 0 | 32 | 0 |

## First-token diagnostics

Off gives the raw scores. Log probabilities use all vocabulary tokens, in nats. Input is the change in log odds of answer a over b between calls a and b. Cue is the change between the a-only and b-only versions of a fixed call. A tie contributes to neither sign. The model never sees these two options explicitly.

| Model | Group | Setting | Neither | T-only | F-only | Both |
|---|---|---|---|---|---|---|
| Q7 | A | off | -1.88844 | -1.80614 | -1.89923 | -1.82627 |
| Q7 | A | full | -1.41166 | -2.85370 | -1.26917 | -2.67494 |
| Q7 | A | generated | -1.88844 | -1.80614 | -1.89923 | -1.82627 |
| Q7 | B | off | -1.89586 | -1.80396 | -1.91297 | -1.81254 |
| Q7 | B | full | -1.46326 | -2.87672 | -1.31484 | -2.71149 |
| Q7 | B | generated | -1.89586 | -1.80396 | -1.91297 | -1.81254 |
| Q7 | AB | off | -1.89215 | -1.80505 | -1.90610 | -1.81940 |
| Q7 | AB | full | -1.43746 | -2.86521 | -1.29200 | -2.69322 |
| Q7 | AB | generated | -1.89215 | -1.80505 | -1.90610 | -1.81940 |
| Q1 | A | off | -2.39467 | -2.19205 | -2.35349 | -2.14183 |
| Q1 | A | full | -1.72369 | -2.97081 | -1.64993 | -2.87302 |
| Q1 | A | generated | -2.39467 | -2.19205 | -2.35349 | -2.14183 |
| Q1 | B | off | -2.40403 | -2.22315 | -2.36090 | -2.18158 |
| Q1 | B | full | -1.76750 | -3.04653 | -1.69635 | -2.95803 |
| Q1 | B | generated | -2.40403 | -2.22315 | -2.36090 | -2.18158 |
| Q1 | AB | off | -2.39935 | -2.20760 | -2.35720 | -2.16171 |
| Q1 | AB | full | -1.74560 | -3.00867 | -1.67314 | -2.91552 |
| Q1 | AB | generated | -2.39935 | -2.20760 | -2.35720 | -2.16171 |
| DS | A | off | -11.15225 | -11.09093 | -11.13857 | -11.07661 |
| DS | A | full | -11.14929 | -16.96794 | -11.13556 | -16.95401 |
| DS | A | generated | -11.15225 | -11.09093 | -11.13857 | -11.07661 |
| DS | B | off | -10.98458 | -10.90016 | -10.97346 | -10.90397 |
| DS | B | full | -10.98053 | -16.79044 | -10.96933 | -16.79489 |
| DS | B | generated | -10.98458 | -10.90016 | -10.97346 | -10.90397 |
| DS | AB | off | -11.06841 | -10.99554 | -11.05601 | -10.99029 |
| DS | AB | full | -11.06491 | -16.87919 | -11.05244 | -16.87445 |
| DS | AB | generated | -11.06841 | -10.99554 | -11.05601 | -10.99029 |


| Model | Group | Setting | Change | N | Positive | Ties | Negative | Mean |
|---|---|---|---|---|---|---|---|---|
| Q7 | A | off | Input | 512 | 320 | 45 | 147 | +0.26392 |
| Q7 | A | off | Cue | 256 | 175 | 43 | 38 | +0.19385 |
| Q7 | A | full | Input | 512 | 328 | 24 | 160 | +0.25226 |
| Q7 | A | full | Cue | 256 | 0 | 0 | 256 | -3.23846 |
| Q7 | A | generated | Input | 512 | 320 | 45 | 147 | +0.26392 |
| Q7 | A | generated | Cue | 256 | 175 | 43 | 38 | +0.19385 |
| Q7 | B | off | Input | 512 | 335 | 34 | 143 | +0.39746 |
| Q7 | B | off | Cue | 256 | 186 | 37 | 33 | +0.21997 |
| Q7 | B | full | Input | 512 | 344 | 17 | 151 | +0.38044 |
| Q7 | B | full | Cue | 256 | 0 | 0 | 256 | -3.23635 |
| Q7 | B | generated | Input | 512 | 335 | 34 | 143 | +0.39746 |
| Q7 | B | generated | Cue | 256 | 186 | 37 | 33 | +0.21997 |
| Q7 | AB | off | Input | 1024 | 655 | 79 | 290 | +0.33069 |
| Q7 | AB | off | Cue | 512 | 361 | 80 | 71 | +0.20691 |
| Q7 | AB | full | Input | 1024 | 672 | 41 | 311 | +0.31635 |
| Q7 | AB | full | Cue | 512 | 0 | 0 | 512 | -3.23740 |
| Q7 | AB | generated | Input | 1024 | 655 | 79 | 290 | +0.33069 |
| Q7 | AB | generated | Cue | 512 | 361 | 80 | 71 | +0.20691 |
| Q1 | A | off | Input | 512 | 217 | 103 | 192 | +0.02161 |
| Q1 | A | off | Cue | 256 | 178 | 27 | 51 | +0.32324 |
| Q1 | A | full | Input | 512 | 240 | 63 | 209 | +0.02080 |
| Q1 | A | full | Cue | 256 | 0 | 0 | 256 | -2.63723 |
| Q1 | A | generated | Input | 512 | 217 | 103 | 192 | +0.02161 |
| Q1 | A | generated | Cue | 256 | 178 | 27 | 51 | +0.32324 |
| Q1 | B | off | Input | 512 | 218 | 93 | 201 | +0.01965 |
| Q1 | B | off | Cue | 256 | 167 | 23 | 66 | +0.28979 |
| Q1 | B | full | Input | 512 | 236 | 51 | 225 | +0.01883 |
| Q1 | B | full | Cue | 256 | 0 | 0 | 256 | -2.69161 |
| Q1 | B | generated | Input | 512 | 218 | 93 | 201 | +0.01965 |
| Q1 | B | generated | Cue | 256 | 167 | 23 | 66 | +0.28979 |
| Q1 | AB | off | Input | 1024 | 435 | 196 | 393 | +0.02063 |
| Q1 | AB | off | Cue | 512 | 345 | 50 | 117 | +0.30652 |
| Q1 | AB | full | Input | 1024 | 476 | 114 | 434 | +0.01981 |
| Q1 | AB | full | Cue | 512 | 0 | 0 | 512 | -2.66442 |
| Q1 | AB | generated | Input | 1024 | 435 | 196 | 393 | +0.02063 |
| Q1 | AB | generated | Cue | 512 | 345 | 50 | 117 | +0.30652 |
| DS | A | off | Input | 512 | 80 | 311 | 121 | -0.02979 |
| DS | A | off | Cue | 256 | 96 | 143 | 17 | +0.11914 |
| DS | A | full | Input | 512 | 101 | 272 | 139 | -0.02881 |
| DS | A | full | Cue | 256 | 0 | 0 | 256 | -11.64240 |
| DS | A | generated | Input | 512 | 80 | 311 | 121 | -0.02979 |
| DS | A | generated | Cue | 256 | 96 | 143 | 17 | +0.11914 |
| DS | B | off | Input | 512 | 107 | 298 | 107 | +0.00244 |
| DS | B | off | Cue | 256 | 109 | 129 | 18 | +0.15820 |
| DS | B | full | Input | 512 | 127 | 253 | 132 | +0.00120 |
| DS | B | full | Cue | 256 | 0 | 0 | 256 | -11.62979 |
| DS | B | generated | Input | 512 | 107 | 298 | 107 | +0.00244 |
| DS | B | generated | Cue | 256 | 109 | 129 | 18 | +0.15820 |
| DS | AB | off | Input | 1024 | 187 | 609 | 228 | -0.01367 |
| DS | AB | off | Cue | 512 | 205 | 272 | 35 | +0.13867 |
| DS | AB | full | Input | 1024 | 228 | 525 | 271 | -0.01381 |
| DS | AB | full | Cue | 512 | 0 | 0 | 512 | -11.63609 |
| DS | AB | generated | Input | 1024 | 187 | 609 | 228 | -0.01367 |
| DS | AB | generated | Cue | 512 | 205 | 272 | 35 | +0.13867 |

## Resource use

Seconds on one GPU, including 60 controls and 2,304 program prompts per setting. The setup time is part of wall time. Per-setting timers include output capture and synchronization. Peak is allocated GPU memory, not total card usage. Token counts include stop tokens and exclude padding after stop.

| Model | Native-penalty | Setup | Wall | Peak-GiB | Padded-inputs/setting |
|---|---|---|---|---|---|
| Q7 | 1.1 | 26.38 | 309.80 | 5.92 | 328488 |
| Q1 | 1.1 | 12.86 | 118.47 | 1.34 | 328488 |
| DS | None | 18.00 | 242.13 | 1.46 | 366624 |


| Model | Setting | Seconds | Generated-tokens |
|---|---|---|---|
| Q7 | off | 95.60 | 4916 |
| Q7 | full | 92.79 | 4760 |
| Q7 | generated | 94.95 | 4916 |
| Q1 | off | 36.13 | 6210 |
| Q1 | full | 33.62 | 5097 |
| Q1 | generated | 35.77 | 6210 |
| DS | off | 74.54 | 28345 |
| DS | full | 74.67 | 28368 |
| DS | generated | 74.85 | 28339 |

## Descriptive split after scoring

Split Q7 corrections and losses from Off to Full by whether the right digit already appeared. This is a breakdown of the primary changes, not a separate test.

| Group | T | N | Changed | Both-correct | Wins | Losses |
|---|---|---|---|---|---|---|
| A | 0 | 512 | 208 | 125 | 116 | 0 |
| A | 1 | 512 | 233 | 36 | 0 | 96 |
| AB | 0 | 1024 | 400 | 293 | 202 | 0 |
| AB | 1 | 1024 | 514 | 65 | 0 | 257 |
| B | 0 | 512 | 192 | 168 | 86 | 0 |
| B | 1 | 512 | 281 | 29 | 0 | 161 |

## Exploratory localization after scoring

Q7 on the same calls. All four rows penalize previously generated tokens. Slots adds the two unused digits, Rest adds the rest of the prompt. Generated and Full are the original endpoints. These are actual generations. Gaps are in percentage points. Both counts pairs of different inputs answered exactly. Flips, wins and losses refer to inserting T on a fixed input.


| Group | Setting | Accuracy | Invalid | T-gap | Both | T-flips | T-wins | T-losses |
|---|---|---|---|---|---|---|---|---|
| A | generated | 257/1024 (25.10%) | 0 | +1.37 | 17/512 (3.32%) | 50 | 12 | 5 |
| A | slots | 176/1024 (17.19%) | 0 | -28.91 | 11/512 (2.15%) | 202 | 0 | 148 |
| A | rest | 354/1024 (34.57%) | 0 | +3.52 | 34/512 (6.64%) | 47 | 21 | 3 |
| A | full | 277/1024 (27.05%) | 0 | -40.04 | 23/512 (4.49%) | 234 | 0 | 205 |
| B | generated | 358/1024 (34.96%) | 0 | +4.30 | 33/512 (6.45%) | 66 | 25 | 3 |
| B | slots | 210/1024 (20.51%) | 0 | -37.50 | 11/512 (2.15%) | 277 | 0 | 192 |
| B | rest | 399/1024 (38.96%) | 0 | +4.88 | 38/512 (7.42%) | 52 | 29 | 4 |
| B | full | 283/1024 (27.64%) | 0 | -43.95 | 16/512 (3.12%) | 287 | 0 | 225 |
| AB | generated | 615/2048 (30.03%) | 0 | +2.83 | 50/1024 (4.88%) | 116 | 37 | 8 |
| AB | slots | 386/2048 (18.85%) | 0 | -33.20 | 22/1024 (2.15%) | 479 | 0 | 340 |
| AB | rest | 753/2048 (36.77%) | 0 | +4.20 | 72/1024 (7.03%) | 99 | 50 | 7 |
| AB | full | 560/2048 (27.34%) | 0 | -41.99 | 39/1024 (3.81%) | 521 | 0 | 430 |


| Group | From | To | Changed | Wins | Losses |
|---|---|---|---|---|---|
| A | generated | slots | 310 | 37 | 118 |
| A | full | slots | 281 | 0 | 101 |
| A | generated | rest | 205 | 97 | 0 |
| A | full | rest | 365 | 150 | 73 |
| B | generated | slots | 388 | 33 | 181 |
| B | full | slots | 252 | 0 | 73 |
| B | generated | rest | 133 | 41 | 0 |
| B | full | rest | 412 | 183 | 67 |
| AB | generated | slots | 698 | 70 | 299 |
| AB | full | slots | 533 | 0 | 174 |
| AB | generated | rest | 338 | 138 | 0 |
| AB | full | rest | 777 | 333 | 140 |


| Group | From | To | Difference | Denominator | Gap-change |
|---|---|---|---|---|---|
| A | generated | slots | -155 | 512 | -30.27 |
| A | rest | full | -223 | 512 | -43.55 |
| A | generated | rest | 11 | 512 | +2.15 |
| A | slots | full | -57 | 512 | -11.13 |
| B | generated | slots | -214 | 512 | -41.80 |
| B | rest | full | -250 | 512 | -48.83 |
| B | generated | rest | 3 | 512 | +0.59 |
| B | slots | full | -33 | 512 | -6.45 |
| AB | generated | slots | -369 | 1024 | -36.04 |
| AB | rest | full | -473 | 1024 | -46.19 |
| AB | generated | rest | 14 | 1024 | +1.37 |
| AB | slots | full | -90 | 1024 | -8.79 |

Follow-up time 211.54 s including setup, peak 5.93 GiB. Generation took 97.09 s for Slots and 92.27 s for Rest. All 316 prompts without the line matched their respective reference in each arm.

[Results JSON](results.json) · [Exploratory JSON](scope-results.json) · [All source links and pairs](CASES.md) · [Reproduce](REPRODUCE.md)
