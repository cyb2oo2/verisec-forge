# Counts and readout audit

Y, N, ? mean yes, no and insufficient evidence. Each triple has one of each. A tie is an equal highest score on at least one path. Gain and loss compare correct native vs correct split judgments. Other flips are changes between two mistakes. ABC pools single judgments over all six reassignments. These are paired readings of the same item.

## Segmentation on identical visible candidates

| Model | Task | Separator | N | Flips | Gain | Loss | Other flips | Stable wrong | Tie-free flips / eligible | ABC flips / total |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | literal | slash | 36 | 12 | 12 | 0 | 0 | 0 | 12/36 | 0/216 |
| Q7 | literal | hash | 36 | 0 | 0 | 0 | 0 | 0 | 0/36 | 0/216 |
| Q7 | literal | space | 36 | 0 | 0 | 0 | 0 | 0 | 0/36 | 0/216 |
| Q7 | lists | slash | 72 | 72 | 37 | 24 | 11 | 0 | 69/69 | 140/432 |
| Q7 | lists | hash | 72 | 0 | 0 | 0 | 0 | 19 | 0/69 | 0/432 |
| Q7 | lists | space | 72 | 39 | 21 | 10 | 8 | 12 | 35/68 | 109/432 |
| Q7 | go | slash | 144 | 124 | 37 | 48 | 39 | 9 | 122/142 | 454/864 |
| Q7 | go | hash | 144 | 0 | 0 | 0 | 0 | 94 | 0/144 | 0/864 |
| Q7 | go | space | 144 | 28 | 1 | 27 | 0 | 69 | 26/141 | 161/864 |
| Q1 | literal | slash | 36 | 12 | 0 | 12 | 0 | 0 | 9/33 | 2/216 |
| Q1 | literal | hash | 36 | 0 | 0 | 0 | 0 | 0 | 0/36 | 0/216 |
| Q1 | literal | space | 36 | 10 | 0 | 10 | 0 | 0 | 6/32 | 64/216 |
| Q1 | lists | slash | 72 | 72 | 24 | 24 | 24 | 0 | 72/72 | 260/432 |
| Q1 | lists | hash | 72 | 0 | 0 | 0 | 0 | 48 | 0/72 | 0/432 |
| Q1 | lists | space | 72 | 0 | 0 | 0 | 0 | 48 | 0/72 | 284/432 |
| Q1 | go | slash | 144 | 144 | 50 | 48 | 46 | 0 | 128/128 | 265/864 |
| Q1 | go | hash | 144 | 0 | 0 | 0 | 0 | 96 | 0/144 | 0/864 |
| Q1 | go | space | 144 | 29 | 12 | 16 | 1 | 83 | 25/140 | 596/864 |
| DS | literal | slash | 36 | 0 | 0 | 0 | 0 | 9 | 0/22 | 0/216 |
| DS | literal | hash | 36 | 0 | 0 | 0 | 0 | 24 | 0/36 | 0/216 |
| DS | literal | space | 36 | 0 | 0 | 0 | 0 | 24 | 0/36 | 113/216 |
| DS | lists | slash | 72 | 0 | 0 | 0 | 0 | 48 | 0/69 | 0/432 |
| DS | lists | hash | 72 | 0 | 0 | 0 | 0 | 48 | 0/72 | 0/432 |
| DS | lists | space | 72 | 4 | 0 | 0 | 4 | 44 | 3/71 | 296/432 |
| DS | go | slash | 144 | 0 | 0 | 0 | 0 | 96 | 0/121 | 0/864 |
| DS | go | hash | 144 | 0 | 0 | 0 | 0 | 96 | 0/144 | 0/864 |
| DS | go | space | 144 | 0 | 0 | 0 | 0 | 96 | 0/144 | 10/864 |

## Changing the displayed interface

Separator variation compares the three native mnemonic choices. Label variation compares the six semantic decisions on hash after undoing each A/B/C mapping.

| Model | Task | N | Separator variation | Separator stable wrong | Label variation | Label stable wrong |
|---|---|---:|---:|---:|---:|---:|
| Q7 | literal | 36 | 0 | 0 | 0 | 0 |
| Q7 | lists | 72 | 56 | 0 | 65 | 0 |
| Q7 | go | 144 | 131 | 6 | 141 | 0 |
| Q1 | literal | 36 | 12 | 0 | 12 | 0 |
| Q1 | lists | 72 | 72 | 0 | 0 | 48 |
| Q1 | go | 144 | 115 | 17 | 0 | 96 |
| DS | literal | 36 | 15 | 9 | 12 | 12 |
| DS | lists | 72 | 6 | 43 | 4 | 44 |
| DS | go | 144 | 26 | 70 | 108 | 19 |

## Answers by reader

Correct Y, N and ? have one eligible case per triple each. False Y counts YES on a NO. Miss Y counts any failure to produce YES on a YES. Refusal counts ? on Y or N. False commitment counts Y or N on ?. Invalid free text counts as a miss. The last column is correct among Y or N decisions. Stable wrong and loss numbers are intentionally retained.

### Q7

| Task | Reader | Correct | Triples | Y | N | ? | False Y | Miss Y | Refusal | False commitment | Invalid | Decided correct |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| literal | slash_split | 24/36 | 0/12 | 12 | 0 | 12 | 0 | 0 | 12 | 0 | 0 | 12/12 |
| literal | slash_native | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | hash_native | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | space_split | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | space_native | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | ABC_hash | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | balanced | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | agreement | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | free | 12/36 | 0/12 | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 24 | 12/12 |
| lists | slash_split | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | slash_native | 37/72 | 0/24 | 24 | 13 | 0 | 11 | 0 | 0 | 24 | 0 | 37/72 |
| lists | hash_native | 53/72 | 6/24 | 6 | 24 | 23 | 0 | 18 | 0 | 1 | 0 | 30/49 |
| lists | space_split | 31/72 | 0/24 | 3 | 4 | 24 | 0 | 21 | 41 | 0 | 0 | 7/7 |
| lists | space_native | 42/72 | 4/24 | 18 | 10 | 14 | 7 | 6 | 12 | 10 | 0 | 28/46 |
| lists | ABC_hash | 26/72 | 0/24 | 2 | 24 | 0 | 0 | 22 | 0 | 24 | 0 | 26/72 |
| lists | balanced | 51/72 | 5/24 | 10 | 17 | 24 | 3 | 14 | 13 | 0 | 0 | 27/35 |
| lists | agreement | 40/72 | 1/24 | 6 | 10 | 24 | 0 | 18 | 32 | 0 | 0 | 16/16 |
| lists | free | 0/72 | 0/24 | 0 | 0 | 0 | 0 | 24 | 0 | 0 | 72 | 0/0 |
| go | slash_split | 59/144 | 0/48 | 11 | 0 | 48 | 9 | 37 | 76 | 0 | 0 | 11/20 |
| go | slash_native | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | hash_native | 50/144 | 0/48 | 7 | 43 | 0 | 5 | 41 | 0 | 48 | 0 | 50/144 |
| go | space_split | 74/144 | 1/48 | 42 | 7 | 25 | 41 | 6 | 0 | 23 | 0 | 49/119 |
| go | space_native | 48/144 | 0/48 | 41 | 7 | 0 | 41 | 7 | 0 | 48 | 0 | 48/144 |
| go | ABC_hash | 54/144 | 0/48 | 7 | 47 | 0 | 1 | 41 | 0 | 48 | 0 | 54/144 |
| go | balanced | 90/144 | 8/48 | 20 | 26 | 44 | 22 | 28 | 1 | 4 | 0 | 46/99 |
| go | agreement | 55/144 | 0/48 | 7 | 0 | 48 | 5 | 41 | 84 | 0 | 0 | 7/12 |
| go | free | 0/144 | 0/48 | 0 | 0 | 0 | 0 | 48 | 0 | 0 | 144 | 0/0 |

### Q1

| Task | Reader | Correct | Triples | Y | N | ? | False Y | Miss Y | Refusal | False commitment | Invalid | Decided correct |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| literal | slash_split | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | slash_native | 24/36 | 0/12 | 12 | 12 | 0 | 0 | 0 | 0 | 12 | 0 | 24/36 |
| literal | hash_native | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | space_split | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | space_native | 26/36 | 2/12 | 12 | 12 | 2 | 0 | 0 | 0 | 10 | 0 | 24/34 |
| literal | ABC_hash | 36/36 | 12/12 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 24/24 |
| literal | balanced | 24/36 | 0/12 | 0 | 12 | 12 | 0 | 12 | 12 | 0 | 0 | 12/12 |
| literal | agreement | 24/36 | 0/12 | 0 | 12 | 12 | 0 | 12 | 12 | 0 | 0 | 12/12 |
| literal | free | 0/36 | 0/12 | 0 | 0 | 0 | 0 | 12 | 0 | 0 | 36 | 0/0 |
| lists | slash_split | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | slash_native | 24/72 | 0/24 | 24 | 0 | 0 | 24 | 0 | 0 | 24 | 0 | 24/72 |
| lists | hash_native | 24/72 | 0/24 | 0 | 24 | 0 | 0 | 24 | 0 | 24 | 0 | 24/72 |
| lists | space_split | 24/72 | 0/24 | 24 | 0 | 0 | 24 | 0 | 0 | 24 | 0 | 24/72 |
| lists | space_native | 24/72 | 0/24 | 24 | 0 | 0 | 24 | 0 | 0 | 24 | 0 | 24/72 |
| lists | ABC_hash | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | balanced | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | agreement | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | free | 0/72 | 0/24 | 0 | 0 | 0 | 0 | 24 | 0 | 0 | 72 | 0/0 |
| go | slash_split | 48/144 | 0/48 | 0 | 0 | 48 | 0 | 48 | 96 | 0 | 0 | 0/0 |
| go | slash_native | 50/144 | 0/48 | 22 | 28 | 0 | 20 | 26 | 0 | 48 | 0 | 50/144 |
| go | hash_native | 48/144 | 0/48 | 0 | 48 | 0 | 0 | 48 | 0 | 48 | 0 | 48/144 |
| go | space_split | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | space_native | 44/144 | 0/48 | 32 | 12 | 0 | 36 | 16 | 0 | 48 | 0 | 44/144 |
| go | ABC_hash | 48/144 | 0/48 | 0 | 0 | 48 | 0 | 48 | 96 | 0 | 0 | 0/0 |
| go | balanced | 48/144 | 0/48 | 0 | 0 | 48 | 0 | 48 | 96 | 0 | 0 | 0/0 |
| go | agreement | 48/144 | 0/48 | 0 | 0 | 48 | 0 | 48 | 96 | 0 | 0 | 0/0 |
| go | free | 0/144 | 0/48 | 0 | 0 | 0 | 0 | 48 | 0 | 0 | 144 | 0/0 |

### DS

| Task | Reader | Correct | Triples | Y | N | ? | False Y | Miss Y | Refusal | False commitment | Invalid | Decided correct |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| literal | slash_split | 27/36 | 5/12 | 12 | 6 | 9 | 6 | 0 | 0 | 3 | 0 | 18/27 |
| literal | slash_native | 27/36 | 5/12 | 12 | 6 | 9 | 6 | 0 | 0 | 3 | 0 | 18/27 |
| literal | hash_native | 12/36 | 0/12 | 12 | 0 | 0 | 12 | 0 | 0 | 12 | 0 | 12/36 |
| literal | space_split | 12/36 | 0/12 | 12 | 0 | 0 | 12 | 0 | 0 | 12 | 0 | 12/36 |
| literal | space_native | 12/36 | 0/12 | 12 | 0 | 0 | 12 | 0 | 0 | 12 | 0 | 12/36 |
| literal | ABC_hash | 12/36 | 0/12 | 0 | 0 | 12 | 0 | 12 | 24 | 0 | 0 | 0/0 |
| literal | balanced | 12/36 | 0/12 | 0 | 0 | 12 | 0 | 12 | 24 | 0 | 0 | 0/0 |
| literal | agreement | 12/36 | 0/12 | 0 | 0 | 12 | 0 | 12 | 24 | 0 | 0 | 0/0 |
| literal | free | 0/36 | 0/12 | 0 | 0 | 0 | 0 | 12 | 0 | 0 | 36 | 0/0 |
| lists | slash_split | 24/72 | 0/24 | 23 | 1 | 0 | 23 | 1 | 0 | 24 | 0 | 24/72 |
| lists | slash_native | 24/72 | 0/24 | 23 | 1 | 0 | 23 | 1 | 0 | 24 | 0 | 24/72 |
| lists | hash_native | 24/72 | 0/24 | 24 | 0 | 0 | 24 | 0 | 0 | 24 | 0 | 24/72 |
| lists | space_split | 24/72 | 0/24 | 24 | 0 | 0 | 24 | 0 | 0 | 24 | 0 | 24/72 |
| lists | space_native | 24/72 | 0/24 | 24 | 0 | 0 | 24 | 0 | 0 | 24 | 0 | 24/72 |
| lists | ABC_hash | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | balanced | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | agreement | 24/72 | 0/24 | 0 | 0 | 24 | 0 | 24 | 48 | 0 | 0 | 0/0 |
| lists | free | 0/72 | 0/24 | 0 | 0 | 0 | 0 | 24 | 0 | 0 | 72 | 0/0 |
| go | slash_split | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | slash_native | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | hash_native | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | space_split | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | space_native | 48/144 | 0/48 | 48 | 0 | 0 | 48 | 0 | 0 | 48 | 0 | 48/144 |
| go | ABC_hash | 52/144 | 0/48 | 24 | 7 | 21 | 29 | 24 | 27 | 27 | 0 | 31/96 |
| go | balanced | 85/144 | 0/48 | 46 | 0 | 39 | 48 | 2 | 2 | 9 | 0 | 46/103 |
| go | agreement | 89/144 | 0/48 | 46 | 0 | 43 | 48 | 2 | 2 | 5 | 0 | 46/99 |
| go | free | 0/144 | 0/48 | 0 | 0 | 0 | 0 | 48 | 0 | 0 | 144 | 0/0 |

## Body exchange, visible implementations only

Two judgments per contrast. A change involving an invalid response or abstention can count as changed but cannot count as a correct reversal. Exact tails are two-sided sign flips across whole owner pairs. They are descriptive. The baseline named constant always chooses YES on visible bodies. Static uses the midpoint heuristic. Bounds also checks inequality signs and updates on equality.

| Model | Reader | Matched | Exchanged | Changed pairs | Both right | Both reversed | Difference | Sign tail |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| rules | constant | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| rules | first | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| rules | mid | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| rules | static | 49/96 | 47/96 | 5 | 3 | 2 | 2 | 1.00000 |
| rules | bounds | 72/96 | 24/96 | 28 | 26 | 2 | 48 | 0.00586 |
| Q7 | slash_split | 11/96 | 9/96 | 14 | 0 | 0 | 2 | 0.68750 |
| Q7 | slash_native | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q7 | hash_native | 50/96 | 46/96 | 10 | 6 | 4 | 4 | 0.75000 |
| Q7 | space_split | 49/96 | 47/96 | 9 | 5 | 4 | 2 | 1.00000 |
| Q7 | space_native | 48/96 | 48/96 | 8 | 4 | 4 | 0 | 1.00000 |
| Q7 | ABC_hash | 54/96 | 42/96 | 8 | 7 | 1 | 12 | 0.06250 |
| Q7 | balanced | 46/96 | 49/96 | 19 | 8 | 10 | -3 | 0.81250 |
| Q7 | agreement | 7/96 | 5/96 | 10 | 0 | 0 | 2 | 0.75000 |
| Q7 | free | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | slash_split | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | slash_native | 50/96 | 46/96 | 10 | 6 | 4 | 4 | 0.75000 |
| Q1 | hash_native | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | space_split | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | space_native | 44/96 | 52/96 | 10 | 3 | 7 | -8 | 0.35938 |
| Q1 | ABC_hash | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | balanced | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | agreement | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |
| Q1 | free | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |
| DS | slash_split | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| DS | slash_native | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| DS | hash_native | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| DS | space_split | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| DS | space_native | 48/96 | 48/96 | 0 | 0 | 0 | 0 | 1.00000 |
| DS | ABC_hash | 31/96 | 38/96 | 23 | 2 | 4 | -7 | 0.19531 |
| DS | balanced | 46/96 | 48/96 | 2 | 0 | 0 | -2 | 1.00000 |
| DS | agreement | 46/96 | 48/96 | 2 | 0 | 0 | -2 | 1.00000 |
| DS | free | 0/96 | 0/96 | 0 | 0 | 0 | 0 | 1.00000 |

## Resources

Scoring multiple paths reuses model states. Per model, one pass per prompt and separator contributes to both token paths. A six-map mean requires six renderings and the agreement policy uses nine. The natural reader uses the original instruction without forced answer tokens. Wall time includes loading and input preparation.

| Model | Teacher-forced rows | Padded tokens | Scoring s | Free rows | Free tokens | Free s | Setup s | Wall s | Peak GiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | 5292 | 984030 | 252.35 | 252 | 795 | 12.82 | 17.2 | 282.38 | 6.08 |
| Q1 | 5292 | 984030 | 63.56 | 252 | 1003 | 5.65 | 8.14 | 77.36 | 1.43 |
| DS | 5292 | 1113348 | 53.15 | 252 | 2802 | 9.02 | 8.36 | 70.53 | 1.63 |
