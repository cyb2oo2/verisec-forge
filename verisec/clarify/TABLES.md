# Clarification results

All counts are per project except exact random expectations and the final two columns. Hit requires a single correct normal prediction. At two questions, wrong means a unanimous wrong prediction, defer includes refuted sets, false-pass means explicitly accepting an incorrect old result, and miss includes deferral. Alarm on an unchanged target is a false alarm. Other-witness counts a different queried call with an observable ordinary mismatch. Last columns give mean number of distinct rows removed and mean remaining target entropy in bits. Empty sets have entropy zero and cannot authorize decisions.

Rows use the same decoder. Lex measures argument overlap. Shape adds type and structural features. Entropy is reply uncertainty. Gain optimizes target information. Plan is a uniform two-step planner. Q7, Q1 and DS use calls and the table. Text is Q7 with calls and old code. Bare gives Q7 only a table. The same text path is decoded under both banks. See [methods](METHOD.md).

## closed · all · new

28 targets, 28 with a correct forecast initially present, 22 with a sufficient subset within budget. Minimum costs `{"0":4,"1":16,"2":2,"None":6}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 4 | 8.167 | 11.933 | 0 | 16.067 | 0 | 0 | 15.467 | 0 | 13.533 | 1.84 | 0.594 |
| lex | 4 | 13 | 20 | 0 | 8 | 0 | 0 | 8 | 0 | 19 | 2.0 | 0.283 |
| shape | 4 | 17 | 21 | 0 | 7 | 0 | 0 | 7 | 0 | 19 | 2.04 | 0.247 |
| entropy | 4 | 18 | 22 | 0 | 6 | 0 | 0 | 6 | 0 | 22 | 2.93 | 0.211 |
| gain | 4 | 20 | 22 | 0 | 6 | 0 | 0 | 6 | 0 | 22 | 2.93 | 0.211 |
| plan | 4 | 20 | 22 | 0 | 6 | 0 | 0 | 6 | 0 | 22 | 2.93 | 0.211 |
| Q7 | 4 | 15 | 16 | 0 | 12 | 0 | 0 | 12 | 0 | 17 | 2.25 | 0.419 |
| Q1 | 4 | 12 | 16 | 0 | 12 | 0 | 0 | 12 | 0 | 17 | 2.21 | 0.419 |
| DS | 4 | 10 | 13 | 0 | 15 | 0 | 0 | 15 | 0 | 10 | 1.79 | 0.525 |
| text | 4 | 12 | 15 | 0 | 13 | 0 | 0 | 13 | 0 | 16 | 2.18 | 0.455 |
| bare | 4 | 11 | 16 | 0 | 12 | 0 | 0 | 12 | 0 | 17 | 2.46 | 0.419 |

## closed · main · new

19 targets, 19 with a correct forecast initially present, 14 with a sufficient subset within budget. Minimum costs `{"0":2,"1":11,"2":1,"None":5}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 2 | 5 | 7.6 | 0 | 11.4 | 0 | 0 | 11.2 | 0 | 9.067 | 1.76 | 0.64 |
| lex | 2 | 8 | 14 | 0 | 5 | 0 | 0 | 5 | 0 | 14 | 2.05 | 0.259 |
| shape | 2 | 12 | 14 | 0 | 5 | 0 | 0 | 5 | 0 | 14 | 2.21 | 0.259 |
| entropy | 2 | 13 | 14 | 0 | 5 | 0 | 0 | 5 | 0 | 15 | 2.74 | 0.259 |
| gain | 2 | 13 | 14 | 0 | 5 | 0 | 0 | 5 | 0 | 15 | 2.74 | 0.259 |
| plan | 2 | 13 | 14 | 0 | 5 | 0 | 0 | 5 | 0 | 15 | 2.74 | 0.259 |
| Q7 | 2 | 8 | 9 | 0 | 10 | 0 | 0 | 10 | 0 | 11 | 2.05 | 0.522 |
| Q1 | 2 | 7 | 10 | 0 | 9 | 0 | 0 | 9 | 0 | 12 | 2.32 | 0.469 |
| DS | 2 | 6 | 8 | 0 | 11 | 0 | 0 | 11 | 0 | 7 | 1.89 | 0.575 |
| text | 2 | 5 | 8 | 0 | 11 | 0 | 0 | 11 | 0 | 10 | 2.0 | 0.575 |
| bare | 2 | 8 | 9 | 0 | 10 | 0 | 0 | 10 | 0 | 11 | 2.42 | 0.522 |

## closed · confirmation · new

9 targets, 9 with a correct forecast initially present, 8 with a sufficient subset within budget. Minimum costs `{"0":2,"1":5,"2":1,"None":1}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 2 | 3.167 | 4.333 | 0 | 4.667 | 0 | 0 | 4.267 | 0 | 4.467 | 2.01 | 0.498 |
| lex | 2 | 5 | 6 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 1.89 | 0.333 |
| shape | 2 | 5 | 7 | 0 | 2 | 0 | 0 | 2 | 0 | 5 | 1.67 | 0.222 |
| entropy | 2 | 5 | 8 | 0 | 1 | 0 | 0 | 1 | 0 | 7 | 3.33 | 0.111 |
| gain | 2 | 7 | 8 | 0 | 1 | 0 | 0 | 1 | 0 | 7 | 3.33 | 0.111 |
| plan | 2 | 7 | 8 | 0 | 1 | 0 | 0 | 1 | 0 | 7 | 3.33 | 0.111 |
| Q7 | 2 | 7 | 7 | 0 | 2 | 0 | 0 | 2 | 0 | 6 | 2.67 | 0.201 |
| Q1 | 2 | 5 | 6 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 2.0 | 0.312 |
| DS | 2 | 4 | 5 | 0 | 4 | 0 | 0 | 4 | 0 | 3 | 1.56 | 0.42 |
| text | 2 | 7 | 7 | 0 | 2 | 0 | 0 | 2 | 0 | 6 | 2.56 | 0.201 |
| bare | 2 | 3 | 7 | 0 | 2 | 0 | 0 | 2 | 0 | 6 | 2.56 | 0.201 |

## closed · changed · new

22 targets, 22 with a correct forecast initially present, 16 with a sufficient subset within budget. Minimum costs `{"1":14,"2":2,"None":6}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 0 | 3.333 | 6.533 | 0 | 15.467 | 0 | 0 | 15.467 | 0 | 11.467 | 1.91 | 0.729 |
| lex | 0 | 7 | 14 | 0 | 8 | 0 | 0 | 8 | 0 | 17 | 2.27 | 0.36 |
| shape | 0 | 11 | 15 | 0 | 7 | 0 | 0 | 7 | 0 | 17 | 2.14 | 0.314 |
| entropy | 0 | 12 | 16 | 0 | 6 | 0 | 0 | 6 | 0 | 18 | 2.95 | 0.269 |
| gain | 0 | 14 | 16 | 0 | 6 | 0 | 0 | 6 | 0 | 18 | 2.95 | 0.269 |
| plan | 0 | 14 | 16 | 0 | 6 | 0 | 0 | 6 | 0 | 18 | 2.95 | 0.269 |
| Q7 | 0 | 9 | 10 | 0 | 12 | 0 | 0 | 12 | 0 | 15 | 2.36 | 0.533 |
| Q1 | 0 | 7 | 10 | 0 | 12 | 0 | 0 | 12 | 0 | 14 | 2.27 | 0.533 |
| DS | 0 | 5 | 7 | 0 | 15 | 0 | 0 | 15 | 0 | 10 | 1.82 | 0.668 |
| text | 0 | 6 | 9 | 0 | 13 | 0 | 0 | 13 | 0 | 14 | 2.27 | 0.579 |
| bare | 0 | 6 | 10 | 0 | 12 | 0 | 0 | 12 | 0 | 14 | 2.41 | 0.533 |

## closed · repairs · new

7 targets, 7 with a correct forecast initially present, 4 with a sufficient subset within budget. Minimum costs `{"1":4,"None":3}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 0 | 1.083 | 2.033 | 0 | 4.967 | 0 | 0 | 4.967 | 0 | 3.3 | 1.83 | 0.757 |
| lex | 0 | 2 | 4 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 2.57 | 0.417 |
| shape | 0 | 3 | 4 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 2.57 | 0.417 |
| entropy | 0 | 4 | 4 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 2.57 | 0.417 |
| gain | 0 | 4 | 4 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 2.57 | 0.417 |
| plan | 0 | 4 | 4 | 0 | 3 | 0 | 0 | 3 | 0 | 5 | 2.57 | 0.417 |
| Q7 | 0 | 2 | 2 | 0 | 5 | 0 | 0 | 5 | 0 | 4 | 2.29 | 0.703 |
| Q1 | 0 | 2 | 3 | 0 | 4 | 0 | 0 | 4 | 0 | 4 | 2.29 | 0.56 |
| DS | 0 | 1 | 1 | 0 | 6 | 0 | 0 | 6 | 0 | 2 | 1.86 | 0.845 |
| text | 0 | 1 | 2 | 0 | 5 | 0 | 0 | 5 | 0 | 4 | 2.29 | 0.703 |
| bare | 0 | 2 | 3 | 0 | 4 | 0 | 0 | 4 | 0 | 4 | 2.29 | 0.56 |

## closed · all · stable control

28 targets, 28 with a correct forecast initially present, 23 with a sufficient subset within budget. Minimum costs `{"0":20,"1":3,"None":5}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 20 | 21.583 | 22.267 | 0 | 5.733 | 0 | 0 | 0 | 0 | 13.533 | 1.92 | 0.299 |
| lex | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 10 | 1.68 | 0.248 |
| shape | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 8 | 1.57 | 0.248 |
| entropy | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 22 | 3.07 | 0.253 |
| gain | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 21 | 2.96 | 0.256 |
| plan | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 21 | 2.96 | 0.256 |
| Q7 | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 12 | 2.07 | 0.265 |
| Q1 | 20 | 22 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 16 | 2.39 | 0.268 |
| DS | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 8 | 1.79 | 0.256 |
| text | 20 | 23 | 23 | 0 | 5 | 0 | 0 | 0 | 0 | 10 | 1.82 | 0.251 |
| bare | 20 | 22 | 22 | 0 | 6 | 0 | 0 | 0 | 0 | 20 | 2.61 | 0.31 |

## old · all · new

28 targets, 9 with a correct forecast initially present, 8 with a sufficient subset within budget. Minimum costs `{"0":4,"1":4,"None":20}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 4 | 4.333 | 4.4 | 8.4 | 15.2 | 12.467 | 8.2 | 20.6 | 0 | 13.533 | 1.11 | 0.098 |
| lex | 4 | 6 | 6 | 4 | 18 | 17 | 4 | 20 | 0 | 19 | 1.25 | 0.036 |
| shape | 4 | 6 | 6 | 4 | 18 | 17 | 4 | 20 | 0 | 19 | 1.32 | 0.036 |
| entropy | 4 | 6 | 5 | 3 | 20 | 19 | 3 | 20 | 0 | 21 | 1.5 | 0.036 |
| gain | 4 | 6 | 5 | 3 | 20 | 19 | 3 | 20 | 0 | 21 | 1.5 | 0.036 |
| plan | 4 | 6 | 5 | 3 | 20 | 19 | 3 | 20 | 0 | 21 | 1.5 | 0.036 |
| Q7 | 4 | 7 | 6 | 7 | 15 | 14 | 7 | 20 | 0 | 16 | 1.29 | 0.036 |
| Q1 | 4 | 7 | 7 | 8 | 13 | 12 | 8 | 20 | 0 | 14 | 1.11 | 0.036 |
| DS | 4 | 7 | 7 | 12 | 9 | 8 | 12 | 20 | 0 | 9 | 0.93 | 0.036 |
| text | 4 | 7 | 6 | 7 | 15 | 14 | 7 | 20 | 0 | 16 | 1.29 | 0.036 |

## old · main · new

19 targets, 5 with a correct forecast initially present, 4 with a sufficient subset within budget. Minimum costs `{"0":2,"1":2,"None":15}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 2 | 2.167 | 2.133 | 6.133 | 10.733 | 8.6 | 5.933 | 15.2 | 0 | 9.067 | 1.09 | 0.114 |
| lex | 2 | 3 | 3 | 2 | 14 | 13 | 2 | 15 | 0 | 14 | 1.32 | 0.053 |
| shape | 2 | 3 | 3 | 2 | 14 | 13 | 2 | 15 | 0 | 14 | 1.42 | 0.053 |
| entropy | 2 | 3 | 2 | 2 | 15 | 14 | 2 | 15 | 0 | 15 | 1.53 | 0.053 |
| gain | 2 | 3 | 2 | 2 | 15 | 14 | 2 | 15 | 0 | 15 | 1.53 | 0.053 |
| plan | 2 | 3 | 2 | 2 | 15 | 14 | 2 | 15 | 0 | 15 | 1.53 | 0.053 |
| Q7 | 2 | 4 | 3 | 6 | 10 | 9 | 6 | 15 | 0 | 10 | 1.21 | 0.053 |
| Q1 | 2 | 4 | 3 | 6 | 10 | 9 | 6 | 15 | 0 | 10 | 1.11 | 0.053 |
| DS | 2 | 4 | 3 | 9 | 7 | 6 | 9 | 15 | 0 | 6 | 0.95 | 0.053 |
| text | 2 | 4 | 3 | 6 | 10 | 9 | 6 | 15 | 0 | 10 | 1.21 | 0.053 |

## old · confirmation · new

9 targets, 4 with a correct forecast initially present, 4 with a sufficient subset within budget. Minimum costs `{"0":2,"1":2,"None":5}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 2 | 2.167 | 2.267 | 2.267 | 4.467 | 3.867 | 2.267 | 5.4 | 0 | 4.467 | 1.14 | 0.063 |
| lex | 2 | 3 | 3 | 2 | 4 | 4 | 2 | 5 | 0 | 5 | 1.11 | 0.0 |
| shape | 2 | 3 | 3 | 2 | 4 | 4 | 2 | 5 | 0 | 5 | 1.11 | 0.0 |
| entropy | 2 | 3 | 3 | 1 | 5 | 5 | 1 | 5 | 0 | 6 | 1.44 | 0.0 |
| gain | 2 | 3 | 3 | 1 | 5 | 5 | 1 | 5 | 0 | 6 | 1.44 | 0.0 |
| plan | 2 | 3 | 3 | 1 | 5 | 5 | 1 | 5 | 0 | 6 | 1.44 | 0.0 |
| Q7 | 2 | 3 | 3 | 1 | 5 | 5 | 1 | 5 | 0 | 6 | 1.44 | 0.0 |
| Q1 | 2 | 3 | 4 | 2 | 3 | 3 | 2 | 5 | 0 | 4 | 1.11 | 0.0 |
| DS | 2 | 3 | 4 | 3 | 2 | 2 | 3 | 5 | 0 | 3 | 0.89 | 0.0 |
| text | 2 | 3 | 3 | 1 | 5 | 5 | 1 | 5 | 0 | 6 | 1.44 | 0.0 |

## old · changed · new

22 targets, 3 with a correct forecast initially present, 2 with a sufficient subset within budget. Minimum costs `{"1":2,"None":20}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 0 | 0.667 | 1.2 | 8.4 | 12.4 | 10.067 | 8.2 | 20.6 | 0 | 11.467 | 1.13 | 0.106 |
| lex | 0 | 2 | 2 | 4 | 16 | 15 | 4 | 20 | 0 | 17 | 1.41 | 0.045 |
| shape | 0 | 2 | 2 | 4 | 16 | 15 | 4 | 20 | 0 | 17 | 1.41 | 0.045 |
| entropy | 0 | 2 | 2 | 3 | 17 | 16 | 3 | 20 | 0 | 18 | 1.55 | 0.045 |
| gain | 0 | 2 | 2 | 3 | 17 | 16 | 3 | 20 | 0 | 18 | 1.55 | 0.045 |
| plan | 0 | 2 | 2 | 3 | 17 | 16 | 3 | 20 | 0 | 18 | 1.55 | 0.045 |
| Q7 | 0 | 2 | 2 | 7 | 13 | 12 | 7 | 20 | 0 | 14 | 1.32 | 0.045 |
| Q1 | 0 | 2 | 2 | 8 | 12 | 11 | 8 | 20 | 0 | 13 | 1.27 | 0.045 |
| DS | 0 | 2 | 2 | 12 | 8 | 7 | 12 | 20 | 0 | 9 | 1.05 | 0.045 |
| text | 0 | 2 | 2 | 7 | 13 | 12 | 7 | 20 | 0 | 14 | 1.32 | 0.045 |

## old · repairs · new

7 targets, 2 with a correct forecast initially present, 1 with a sufficient subset within budget. Minimum costs `{"1":1,"None":6}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 0 | 0.333 | 0.6 | 2.1 | 4.3 | 2.7 | 2.1 | 6.4 | 0 | 3.3 | 1.11 | 0.231 |
| lex | 0 | 1 | 1 | 1 | 5 | 4 | 1 | 6 | 0 | 5 | 1.43 | 0.143 |
| shape | 0 | 1 | 1 | 1 | 5 | 4 | 1 | 6 | 0 | 5 | 1.43 | 0.143 |
| entropy | 0 | 1 | 1 | 1 | 5 | 4 | 1 | 6 | 0 | 5 | 1.43 | 0.143 |
| gain | 0 | 1 | 1 | 1 | 5 | 4 | 1 | 6 | 0 | 5 | 1.43 | 0.143 |
| plan | 0 | 1 | 1 | 1 | 5 | 4 | 1 | 6 | 0 | 5 | 1.43 | 0.143 |
| Q7 | 0 | 1 | 1 | 2 | 4 | 3 | 2 | 6 | 0 | 4 | 1.29 | 0.143 |
| Q1 | 0 | 1 | 1 | 3 | 3 | 2 | 3 | 6 | 0 | 3 | 1.14 | 0.143 |
| DS | 0 | 1 | 1 | 4 | 2 | 1 | 4 | 6 | 0 | 2 | 1.0 | 0.143 |
| text | 0 | 1 | 1 | 2 | 4 | 3 | 2 | 6 | 0 | 4 | 1.29 | 0.143 |

## old · all · stable control

28 targets, 28 with a correct forecast initially present, 24 with a sufficient subset within budget. Minimum costs `{"0":20,"1":4,"None":4}`.

| Route | Hit@0 | Hit@1 | Hit@2 | Wrong | Defer | Refuted | False-pass | Miss | False-alarm | Other-witness | Rows-removed | Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| random | 20 | 16.417 | 13.333 | 0.2 | 14.467 | 12.467 | 0 | 0 | 0.2 | 13.533 | 1.3 | 0.11 |
| lex | 20 | 19 | 15 | 0 | 13 | 9 | 0 | 0 | 0 | 10 | 1.11 | 0.196 |
| shape | 20 | 19 | 17 | 0 | 11 | 7 | 0 | 0 | 0 | 8 | 1.04 | 0.196 |
| entropy | 20 | 20 | 16 | 0 | 12 | 9 | 0 | 0 | 0 | 11 | 1.29 | 0.143 |
| gain | 20 | 20 | 16 | 0 | 12 | 9 | 0 | 0 | 0 | 11 | 1.29 | 0.143 |
| plan | 20 | 20 | 16 | 0 | 12 | 9 | 0 | 0 | 0 | 11 | 1.29 | 0.143 |
| Q7 | 20 | 20 | 18 | 0 | 10 | 8 | 0 | 0 | 0 | 10 | 1.21 | 0.104 |
| Q1 | 20 | 22 | 18 | 0 | 10 | 10 | 0 | 0 | 0 | 12 | 1.43 | 0.0 |
| DS | 20 | 20 | 17 | 0 | 11 | 9 | 0 | 0 | 0 | 9 | 1.18 | 0.107 |
| text | 20 | 21 | 15 | 0 | 13 | 9 | 0 | 0 | 0 | 10 | 1.07 | 0.217 |

## Paired Q7 versus gain on new targets

The primary comparison uses the closed family. Two-sided sign tests exclude ties. The owner test groups projects before comparing signs. These are descriptive checks on a convenience sample.

| Family | Split | Wins | Losses | Ties | Δ-project-pp | Sign-p | Owners | Δ-owner-pp | Owner-sign-p |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| closed | all | 0 | 6 | 22 | -21.43 | 0.03125 | 22 | -19.48 | 0.0625 |
| closed | main | 0 | 5 | 14 | -26.32 | 0.0625 | 13 | -25.27 | 0.125 |
| closed | confirmation | 0 | 1 | 8 | -11.11 | 1 | 9 | -11.11 | 1 |
| old | all | 1 | 0 | 27 | 3.57 | 1 | 22 | 0.65 | 1 |
| old | main | 1 | 0 | 18 | 5.26 | 1 | 13 | 1.1 | 1 |
| old | confirmation | 0 | 0 | 9 | 0.0 | 1 | 9 | 0.0 | 1 |

## Two fixed choices versus reselecting the second

Different compares unordered pairs. For plan the fixed pair optimizes both steps jointly without a reply. Other methods use the two highest first-round ranks.

| Bank | Route | Different | Fixed-hits | Active-hits | Gained | Lost |
| --- | --- | --- | --- | --- | --- | --- |
| matrix | Q7 | 11 | 18 | 16 | 1 | 3 |
| matrix | Q1 | 14 | 17 | 16 | 2 | 3 |
| matrix | DS | 12 | 13 | 13 | 2 | 2 |
| matrix | gain | 8 | 21 | 22 | 1 | 0 |
| matrix | plan | 23 | 22 | 22 | 0 | 0 |
| old | Q7 | 7 | 5 | 6 | 1 | 0 |
| old | Q1 | 18 | 6 | 7 | 2 | 1 |
| old | DS | 13 | 7 | 7 | 0 | 0 |
| old | gain | 2 | 5 | 5 | 0 | 0 |
| old | plan | 23 | 7 | 5 | 0 | 2 |

## Earlier program plus three alternative policies

Means per eligible project. Uniform includes all 220 triples. The same deterministic gain rule makes both purchases. Corrections include features. A target hit does not establish generalization.

| Selection | Compatible | Distinct | Correction-available | Hit | Wrong | Refuted |
| --- | --- | --- | --- | --- | --- | --- |
| model | 2.1429 | 0.4286 | 0.0714 | 0.1786 | 0.1786 | 0.6429 |
| random | 2.6161 | 0.2289 | 0.0268 | 0.1518 | 0.1666 | 0.6727 |

## Measurements

| Model | Stage | Placements | Tokens | Seconds |
| --- | --- | --- | --- | --- |
| Q7 | first/bare | 354 | 76368 | 25.1429 |
| Q7 | first/matrix | 354 | 114280 | 36.3953 |
| Q7 | first/old | 354 | 101622 | 47.9137 |
| Q7 | first/text | 354 | 124212 | 52.3109 |
| Q7 | judge/matrix | 186 | 21150 | 9.5785 |
| Q7 | propose/propose | 372 | 163896 | 72.0916 |
| Q7 | second/bare | 292 | 53964 | 25.9594 |
| Q7 | second/matrix | 292 | 89025 | 42.881 |
| Q7 | second/old | 292 | 81112 | 37.082 |
| Q7 | second/text | 292 | 105034 | 50.6022 |
| Q1 | first/matrix | 354 | 114280 | 14.4437 |
| Q1 | first/old | 354 | 101622 | 12.1638 |
| Q1 | second/matrix | 292 | 87956 | 9.7512 |
| Q1 | second/old | 292 | 80626 | 10.0224 |
| DS | first/matrix | 354 | 123504 | 13.0793 |
| DS | first/old | 354 | 110846 | 10.8683 |
| DS | second/matrix | 292 | 97648 | 9.8897 |
| DS | second/old | 292 | 89879 | 9.2912 |

| Model | Main-placements | Main-tokens | Batch-s | Load-s | Peak-GiB |
| --- | --- | --- | --- | --- | --- |
| Q7 | 3142 | 930663 | 399.9574 | 17.167 | 6.044 |
| Q1 | 1292 | 384484 | 46.3812 | 5.204 | 1.394 |
| DS | 1292 | 421877 | 43.1285 | 4.526 | 1.027 |

The supplemental switch run, aborted initial attempt and timing boundaries are described in [reproduction](REPRODUCE.md).

| CPU-route | Episodes | Median-ms |
| --- | --- | --- |
| closed/lex | 62 | 26.325 |
| closed/shape | 62 | 26.724 |
| closed/gain | 62 | 26.171 |
| closed/plan | 62 | 34.775 |
| old/lex | 62 | 24.826 |
| old/shape | 62 | 24.157 |
| old/gain | 62 | 24.826 |
| old/plan | 62 | 31.584 |

## Supplemental stress tests

| Project | Extra | Verified | Added | Closed-before | Closed-after | Old-before | Old-after |
| --- | --- | --- | --- | --- | --- | --- | --- |
| human-format | 5 | 5 | 3 | right | right | refuted | refuted |
| javascript-number-formatter | 82 | 82 | 11 | right | right | refuted | refuted |
| format-thousands | 3 | 3 | 1 | ambiguous | ambiguous | refuted | refuted |
| string-similarity | 0 | 0 | 0 | right | right | right | right |
| just | 8 | 8 | 0 | right | right | refuted | refuted |
| filesize.js | 213 | 213 | 7 | right | right | refuted | refuted |
| short-number | 15 | 15 | 0 | right | right | refuted | refuted |
| pretty-number | 7 | 7 | 0 | right | right | refuted | refuted |
| runes | 10 | 10 | 0 | right | right | refuted | refuted |
| zero-fill | 2 | 2 | 1 | right | right | refuted | refuted |
| is-iterable | 0 | 0 | 0 | ambiguous | ambiguous | wrong | wrong |
| shallow-equals | 0 | 0 | 0 | ambiguous | ambiguous | wrong | wrong |
| is-empty | 4 | 4 | 0 | ambiguous | ambiguous | ambiguous | ambiguous |
| snakecase | 30 | 30 | 0 | right | right | refuted | refuted |
| eastasianwidth | 15 | 15 | 0 | right | right | refuted | refuted |
| is-numeric | 25 | 25 | 1 | right | right | refuted | refuted |
| to-boolean | 1 | 1 | 0 | ambiguous | ambiguous | wrong | wrong |
| from-exponential | 23 | 23 | 2 | right | right | right | right |
| has-flag | 0 | 0 | 0 | right | right | refuted | refuted |
| hex-rgb | 0 | 0 | 0 | right | right | refuted | refuted |
| leven | 23 | 23 | 14 | ambiguous | right | refuted | refuted |
| plur | 14 | 14 | 5 | right | right | refuted | refuted |
| replace-string | 5 | 5 | 1 | right | right | refuted | refuted |
| rgb-hex | 5 | 5 | 5 | right | right | refuted | refuted |
| round-to | 37 | 37 | 25 | right | right | refuted | refuted |
| pluralize-fr | 0 | 0 | 0 | right | right | refuted | refuted |
| es-toolkit | 22 | 22 | 9 | right | right | refuted | refuted |
| trim-trailing-lines | 1 | 1 | 0 | right | right | right | right |

| Project | Set | N | Earlier-errors | Later-errors | Adapter-errors | Broken-agreements |
| --- | --- | --- | --- | --- | --- | --- |
| from-exponential | remaining | 23 | 1 | 0 | 0 | 0 |
| from-exponential | grid | 32 | 32 | 0 | 16 | 0 |
| from-exponential | long | 16 | 16 | 0 | 16 | 0 |
| from-exponential | short | 16 | 16 | 0 | 0 | 0 |
| trim-trailing-lines | remaining | 1 | 0 | 0 | 0 | 0 |
| trim-trailing-lines | grid | 72 | 36 | 0 | 64 | 32 |
| trim-trailing-lines | padded | 64 | 32 | 0 | 64 | 32 |
| trim-trailing-lines | plain | 8 | 4 | 0 | 0 | 0 |
