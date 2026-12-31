# Full tables · Python execution study

Q7 = Qwen2.5-Coder 7B. Q1 = Qwen2.5-Coder 1.5B. DS = DeepSeek-Coder 1.3B. All are instruction checkpoints. [Protocol](PROTOCOL.md) · [Sources](CASES.md) · [Audit](REPRODUCE.md)

## Calibration before interpreting comparisons

All three requirements must pass. Copy ≥11/12, one-step addition ≥18/24 and valid ≥32/36. Keep failed measurements for diagnosis. Numeric checks calibrate integer formatting and easy arithmetic, not program tracing.

| Model | Channel | Copy/12 | Addition/24 | Valid/36 | Gate |
| --- | --- | --- | --- | --- | --- |
| Q7 | word | 12 | 20 | 36 | pass |
| Q7 | number | 12 | 24 | 36 | pass |
| Q7 | sequence | 12 | 20 | 36 | pass |
| Q1 | word | 6 | 12 | 36 | fail |
| Q1 | number | 12 | 24 | 36 | pass |
| Q1 | sequence | 6 | 12 | 36 | fail |
| DS | word | 0 | 0 | 0 | fail |
| DS | number | 0 | 0 | 0 | fail |
| DS | sequence | 12 | 12 | 36 | fail |

## Decisions

Each row covers 96 test calls. Swap the correct labels by exchanging one axis of every block. Invalid answers count for neither side. Yes and No columns count correct decisions on 48 of each. All four requires a complete block. Tail flips the contrast signs of 12 project pairs exhaustively. Given rows disclose the true return. Numeric gate compares the separately generated integer against the claim. Three quarters is primary. All other depths are diagnostics.

### Q7

| Channel | Correct | Swapped | Invalid | True-Yes | True-No | All-four/24 | Tail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| free | 48 | 48 | 0 | 37 | 11 | 0 | 1.0 |
| first_token | 48 | 48 | 0 | 37 | 11 | 0 | 1.0 |
| sequence | 49 | 47 | 0 | 36 | 13 | 0 | 1.0 |
| given_free | 96 | 0 | 0 | 48 | 48 | 24 | 0.000488 |
| given_sequence | 95 | 1 | 0 | 47 | 48 | 23 | 0.000488 |
| always_yes | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| numeric_gate | 49 | 47 | 0 | 16 | 33 | 0 | 1.0 |
| half | 47 | 49 | 0 | 21 | 26 | 0 | 1.0 |
| last | 45 | 51 | 0 | 26 | 19 | 0 | 0.617188 |
| quarter | 50 | 46 | 0 | 37 | 13 | 0 | 0.75 |
| text | 49 | 47 | 0 | 29 | 20 | 0 | 1.0 |
| three_quarters | 48 | 48 | 0 | 33 | 15 | 0 | 1.0 |

### Q1

| Channel | Correct | Swapped | Invalid | True-Yes | True-No | All-four/24 | Tail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| free | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| first_token | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| sequence | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| given_free | 96 | 0 | 0 | 48 | 48 | 24 | 0.000488 |
| given_sequence | 96 | 0 | 0 | 48 | 48 | 24 | 0.000488 |
| always_yes | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| numeric_gate | 47 | 49 | 0 | 11 | 36 | 0 | 1.0 |
| half | 46 | 50 | 0 | 19 | 27 | 0 | 0.75 |
| last | 45 | 51 | 0 | 16 | 29 | 0 | 0.53125 |
| quarter | 47 | 49 | 0 | 21 | 26 | 0 | 1.0 |
| text | 49 | 47 | 0 | 29 | 20 | 0 | 1.0 |
| three_quarters | 45 | 51 | 0 | 18 | 27 | 0 | 0.5 |

### DS

| Channel | Correct | Swapped | Invalid | True-Yes | True-No | All-four/24 | Tail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| free | 0 | 0 | 96 | 0 | 0 | 0 | 1.0 |
| first_token | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| sequence | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| given_free | 0 | 0 | 96 | 0 | 0 | 0 | 1.0 |
| given_sequence | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| always_yes | 48 | 48 | 0 | 48 | 0 | 0 | 1.0 |
| numeric_gate | 0 | 0 | 96 | 0 | 0 | 0 | 1.0 |
| half | 46 | 50 | 0 | 23 | 23 | 0 | 1.0 |
| last | 44 | 52 | 0 | 22 | 22 | 0 | 0.25 |
| quarter | 51 | 45 | 0 | 24 | 27 | 0 | 0.5 |
| text | 49 | 47 | 0 | 29 | 20 | 0 | 1.0 |
| three_quarters | 48 | 48 | 0 | 23 | 25 | 0 | 1.0 |

## Functional family breakdown

Correct / total. Each project contributes four calls. Family counts can be small.

| Model | Channel | area | inc | loot | product | run | water |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Q7 | free | 7/16 | 8/16 | 9/16 | 7/16 | 9/16 | 8/16 |
| Q7 | sequence | 7/16 | 8/16 | 9/16 | 8/16 | 9/16 | 8/16 |
| Q7 | numeric_gate | 8/16 | 8/16 | 7/16 | 8/16 | 10/16 | 8/16 |
| Q7 | three_quarters | 6/16 | 9/16 | 10/16 | 6/16 | 9/16 | 8/16 |
| Q7 | text | 10/16 | 4/16 | 9/16 | 9/16 | 10/16 | 7/16 |
| Q1 | free | 8/16 | 8/16 | 8/16 | 8/16 | 8/16 | 8/16 |
| Q1 | sequence | 8/16 | 8/16 | 8/16 | 8/16 | 8/16 | 8/16 |
| Q1 | numeric_gate | 7/16 | 8/16 | 8/16 | 9/16 | 8/16 | 7/16 |
| Q1 | three_quarters | 3/16 | 8/16 | 8/16 | 9/16 | 10/16 | 7/16 |
| Q1 | text | 10/16 | 4/16 | 9/16 | 9/16 | 10/16 | 7/16 |
| DS | free | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 |
| DS | sequence | 8/16 | 8/16 | 8/16 | 8/16 | 8/16 | 8/16 |
| DS | numeric_gate | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 |
| DS | three_quarters | 9/16 | 7/16 | 8/16 | 8/16 | 8/16 | 8/16 |
| DS | text | 10/16 | 4/16 | 9/16 | 9/16 | 10/16 | 7/16 |

## Probe sensitivity and paired changes

512 whole training pair sign masks on the primary verdict probe. Tail uses add-one smoothing.

| Model | Observed | Mean | Minimum | Maximum | Tail |
| --- | --- | --- | --- | --- | --- |
| Q7 | 48 | 47.729 | 39 | 58 | 0.53021 |
| Q1 | 45 | 48.193 | 39 | 56 | 0.92788 |
| DS | 48 | 47.994 | 42 | 56 | 0.60234 |

The reference is the free verdict unless named. Value to probe compares integer accuracy. Both includes only joint successes.

| Model | Alternative | Recovered | Lost | Both |
| --- | --- | --- | --- | --- |
| Q7 | sequence | 2 | 1 | 47 |
| Q7 | given_free | 48 | 0 | 48 |
| Q7 | numeric_gate | 34 | 33 | 15 |
| Q7 | three_quarters | 9 | 9 | 39 |
| Q7 | value_to_probe | 26 | 22 | 7 |
| Q7 | sequence_to_probe | 8 | 9 | 40 |
| Q7 | sequence_to_given | 46 | 0 | 49 |
| Q1 | sequence | 0 | 0 | 48 |
| Q1 | given_free | 48 | 0 | 48 |
| Q1 | numeric_gate | 36 | 37 | 11 |
| Q1 | three_quarters | 27 | 30 | 18 |
| Q1 | value_to_probe | 33 | 15 | 5 |
| Q1 | sequence_to_probe | 27 | 30 | 18 |
| Q1 | sequence_to_given | 48 | 0 | 48 |
| DS | sequence | 48 | 0 | 0 |
| DS | given_free | 0 | 0 | 0 |
| DS | numeric_gate | 0 | 0 | 0 |
| DS | three_quarters | 48 | 0 | 0 |
| DS | value_to_probe | 42 | 0 | 0 |
| DS | sequence_to_probe | 25 | 25 | 23 |
| DS | sequence_to_given | 0 | 0 | 48 |

## Open integers and loop observations

Each cell reports exact / invalid. Denominator 96 except for the 88 calls whose return digit appeared in training. The restricted column uses the primary numeric probe. The final observation equals the return in 94 calls.

| Model | First | Second | Final | Return | ¼ | ½ | ¾ | Last-layer | ¾-seen |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q7 | 27 / 0 | 24 / 0 | 25 / 0 | 29 / 0 | 36 / 0 | 36 / 0 | 33 / 0 | 42 / 0 | 33 / 0 |
| Q1 | 6 / 0 | 5 / 0 | 16 / 0 | 20 / 0 | 39 / 0 | 38 / 0 | 38 / 0 | 37 / 0 | 38 / 0 |
| DS | 0 / 96 | 0 / 96 | 0 / 96 | 0 / 96 | 40 / 0 | 37 / 0 | 42 / 0 | 37 / 0 | 42 / 0 |

Earliest disagreement in diagnostic order across separate prompts. Counts include invalid responses in parentheses.

| Model | First | Second | Final | Return | All-correct |
| --- | --- | --- | --- | --- | --- |
| Q7 | 69 (0) | 17 (0) | 7 (0) | 0 (0) | 3 |
| Q1 | 90 (0) | 4 (0) | 0 (0) | 1 (0) | 1 |
| DS | 96 (96) | 0 (0) | 0 (0) | 0 (0) | 0 |

## Local inference cost

Seconds on one RTX 4070 Ti, including setup in total. Peak allocated GPU memory in GiB. 480 pre-answer embeddings, 936 free generations and 744 teacher-forced paths per model. Pass times cover different workloads. Source screening, CPU probe fitting and the extra run below are excluded.

| Model | Setup | Hidden | Free | Candidates | Total | GiB |
| --- | --- | --- | --- | --- | --- | --- |
| Q7 | 20.7 | 17.23 | 39.92 | 27.06 | 104.99 | 6.13 |
| Q1 | 8.27 | 4.27 | 15.9 | 6.94 | 35.42 | 1.41 |
| DS | 7.62 | 4.1 | 38.64 | 5.97 | 56.39 | 1.39 |

## Exploratory checks added after scoring

The modal training return is 3. Always predicting it gives 38/96 on the test set.

Compare the mean Yes-minus-No score on the two true cells with the two false cells per block. This removes any purely additive row and column effects. Positive means a higher mean on true cells. Separated requires both true scores to exceed both false scores. Pair signs pool the two blocks. A new threshold is never fitted. Given uses the interpreter result.

| Model | Scores | Positive/24 | Ties | Separated/24 | Positive/12 | Pair-ties |
| --- | --- | --- | --- | --- | --- | --- |
| Q7 | sequence | 13 | 0 | 2 | 6 | 0 |
| Q7 | three_quarters | 10 | 0 | 2 | 6 | 0 |
| Q7 | text | 11 | 0 | 3 | 5 | 0 |
| Q7 | given_sequence | 24 | 0 | 24 | 12 | 0 |
| Q1 | sequence | 16 | 0 | 0 | 8 | 0 |
| Q1 | three_quarters | 15 | 0 | 0 | 8 | 0 |
| Q1 | text | 11 | 0 | 3 | 5 | 0 |
| Q1 | given_sequence | 24 | 0 | 24 | 12 | 0 |
| DS | sequence | 12 | 0 | 0 | 3 | 0 |
| DS | three_quarters | 9 | 0 | 0 | 4 | 0 |
| DS | text | 11 | 0 | 3 | 5 | 0 |
| DS | given_sequence | 0 | 0 | 0 | 0 | 0 |

Consistency across separately asked questions. Compare each verdict with the claim checked against the corresponding predicted integer. Binary and number probes go together. Numeric gate is consistent by construction. Both right means correct verdict and exact value. A contradiction requires two valid answers.

| Model | Channel | Yes | Both-valid | Contradictions | Both-right |
| --- | --- | --- | --- | --- | --- |
| Q7 | free | 74 | 96 | 67 | 11 |
| Q7 | sequence | 71 | 96 | 66 | 12 |
| Q7 | numeric_gate | 31 | 96 | 0 | 29 |
| Q7 | three_quarters | 66 | 96 | 48 | 18 |
| Q1 | free | 96 | 96 | 73 | 11 |
| Q1 | sequence | 96 | 96 | 73 | 11 |
| Q1 | numeric_gate | 23 | 96 | 0 | 20 |
| Q1 | three_quarters | 39 | 96 | 33 | 22 |
| DS | free | 0 | 0 | 0 | 0 |
| DS | sequence | 96 | 0 | 0 | 0 |
| DS | numeric_gate | 0 | 0 | 0 | 0 |
| DS | three_quarters | 46 | 96 | 54 | 19 |

### Q7 repeated with one prompt per batch

Independent inference using the reconstructed packet, same questions, no padding. 231.04 s and 5.65 GiB. 67 word/number contradictions. The primary evaluation is unchanged.

| Channel | Original-correct | Single-correct | Answer-changes |
| --- | --- | --- | --- |
| free | 48 | 48 | 0 |
| sequence | 49 | 49 | 2 |
| three_quarters | 48 | 48 | 0 |
| given_free | 96 | 96 | 0 |
| given_sequence | 95 | 94 | 1 |
| numeric_gate | 49 | 49 | 0 |
| value | 29 | 29 | 0 |
| first | 27 | 26 | 3 |
| second | 24 | 24 | 0 |
| last | 25 | 25 | 0 |
