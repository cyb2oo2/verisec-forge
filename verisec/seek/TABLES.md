# Results by intervention and budget

Each cell counts owners. Prefixes 1–4 give cumulative first hits. Exact means the expected value is right at that hit. Reports also need a matching citation, with B allowed to cite the entire contract. Raw FP counts ordinary controls with at least one unsupported alarm before verification. Checked FP is zero by the definition of the verifier. Slots stop on first hit. Calls omit duplicates. Withheld counts question marks among distinct calls. The last three selectors need no model to find a trigger. Their expected values and citations below use the same reader as the first three.

Main and confirmation are subsets of history. The three message fixes and two inferred transitions are also subsets of history. Do not add overlapping strata. Left-out executions are excluded from all normal-return metrics.

## Q7

| Subset (+ / − / excluded) | Policy | 1 | 2 | 3 | 4 | Exact | Reports | Raw FP | Slots | Calls | Withheld |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| history (5/12/0) | code | 2 | 3 | 3 | 3 | 3 | 0 | 0 | 60 | 40 | 40 |
| history (5/12/0) | masked | 2 | 3 | 3 | 3 | 3 | 0 | 0 | 60 | 38 | 38 |
| history (5/12/0) | shuffled | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 63 | 36 | 36 |
| history (5/12/0) | random | 1 | 3 | 4 | 4 | 2 | 0 | 0 | 60 | 60 | 60 |
| history (5/12/0) | boundary | 1 | 3 | 3 | 4 | 2 | 0 | 0 | 61 | 61 | 61 |
| history (5/12/0) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 62 | 62 | 62 |
| Expected | uniform | 1.708 | 2.629 | 3.172 | 3.523 | — | — | — | — | — | — |
| message fix (3/0/0) | code | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 9 | 5 | 5 |
| message fix (3/0/0) | masked | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 9 | 5 | 5 |
| message fix (3/0/0) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 5 | 5 |
| message fix (3/0/0) | random | 1 | 1 | 2 | 2 | 1 | 0 | 0 | 8 | 8 | 8 |
| message fix (3/0/0) | boundary | 0 | 1 | 1 | 2 | 1 | 0 | 0 | 10 | 10 | 10 |
| message fix (3/0/0) | static | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 12 | 12 |
| Expected | uniform | 0.564 | 0.994 | 1.326 | 1.589 | — | — | — | — | — | — |
| inferred (2/0/0) | code | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 3 | 3 | 3 |
| inferred (2/0/0) | masked | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 3 | 3 | 3 |
| inferred (2/0/0) | shuffled | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 3 | 3 | 3 |
| inferred (2/0/0) | random | 0 | 2 | 2 | 2 | 1 | 0 | 0 | 4 | 4 | 4 |
| inferred (2/0/0) | boundary | 1 | 2 | 2 | 2 | 1 | 0 | 0 | 3 | 3 | 3 |
| inferred (2/0/0) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 2 | 2 | 2 |
| Expected | uniform | 1.144 | 1.635 | 1.845 | 1.935 | — | — | — | — | — | — |
| equivalent (0/12/0) | code | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 32 | 32 |
| equivalent (0/12/0) | masked | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 30 | 30 |
| equivalent (0/12/0) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 28 | 28 |
| equivalent (0/12/0) | random | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 48 | 48 |
| equivalent (0/12/0) | boundary | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 48 | 48 |
| equivalent (0/12/0) | static | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 48 | 48 |
| main (2/6/0) | code | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 29 | 19 | 19 |
| main (2/6/0) | masked | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 29 | 18 | 18 |
| main (2/6/0) | shuffled | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 29 | 16 | 16 |
| main (2/6/0) | random | 0 | 1 | 2 | 2 | 0 | 0 | 0 | 29 | 29 | 29 |
| main (2/6/0) | boundary | 0 | 2 | 2 | 2 | 1 | 0 | 0 | 28 | 28 | 28 |
| main (2/6/0) | static | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 29 | 29 | 29 |
| Expected | uniform | 0.717 | 1.086 | 1.297 | 1.433 | — | — | — | — | — | — |
| confirm (3/6/0) | code | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 31 | 21 | 21 |
| confirm (3/6/0) | masked | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 31 | 20 | 20 |
| confirm (3/6/0) | shuffled | 0 | 1 | 1 | 1 | 1 | 0 | 0 | 34 | 20 | 20 |
| confirm (3/6/0) | random | 1 | 2 | 2 | 2 | 2 | 0 | 0 | 31 | 31 | 31 |
| confirm (3/6/0) | boundary | 1 | 1 | 1 | 2 | 1 | 0 | 0 | 33 | 33 | 33 |
| confirm (3/6/0) | static | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 33 | 33 | 33 |
| Expected | uniform | 0.992 | 1.543 | 1.874 | 2.090 | — | — | — | — | — | — |
| current (2/9/1) | code | 0 | 2 | 2 | 2 | 2 | 0 | 0 | 40 | 29 | 29 |
| current (2/9/1) | masked | 0 | 1 | 2 | 2 | 2 | 0 | 0 | 41 | 27 | 27 |
| current (2/9/1) | shuffled | 0 | 2 | 2 | 2 | 1 | 0 | 0 | 40 | 23 | 23 |
| current (2/9/1) | random | 0 | 1 | 2 | 2 | 0 | 0 | 0 | 41 | 41 | 41 |
| current (2/9/1) | boundary | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 38 | 38 |
| current (2/9/1) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 38 | 38 |
| Expected | uniform | 1.144 | 1.635 | 1.845 | 1.935 | — | — | — | — | — | — |

| Subset | Unique to code vs union | Lost vs union | Code vs signature only (+/−) | Free valid / hit / report | Rule pre / post / faithful / verified |
|---|---:|---:|---|---|---|
| confirm | 1 | 1 | 0/0 | 9/1/1 | 8/9/9/2 |
| current | 0 | 0 | 0/0 | 11/2/2 | 9/10/10/2 |
| equivalent | 0 | 0 | 0/0 | 12/0/0 | 10/12/12/0 |
| history | 1 | 2 | 0/0 | 17/2/2 | 15/17/17/3 |
| inferred | 0 | 0 | 0/0 | 2/2/2 | 2/2/2/2 |
| main | 0 | 1 | 0/0 | 8/1/1 | 7/8/8/1 |
| message fix | 1 | 2 | 0/0 | 3/0/0 | 3/3/3/1 |

## Q1

| Subset (+ / − / excluded) | Policy | 1 | 2 | 3 | 4 | Exact | Reports | Raw FP | Slots | Calls | Withheld |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| history (5/12/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 65 | 17 | 17 |
| history (5/12/0) | masked | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 65 | 17 | 17 |
| history (5/12/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 65 | 17 | 17 |
| history (5/12/0) | random | 1 | 3 | 4 | 4 | 0 | 0 | 0 | 60 | 60 | 60 |
| history (5/12/0) | boundary | 1 | 3 | 3 | 4 | 0 | 0 | 0 | 61 | 61 | 61 |
| history (5/12/0) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 62 | 62 | 62 |
| Expected | uniform | 1.708 | 2.629 | 3.172 | 3.523 | — | — | — | — | — | — |
| message fix (3/0/0) | code | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 3 | 3 |
| message fix (3/0/0) | masked | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 3 | 3 |
| message fix (3/0/0) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 3 | 3 |
| message fix (3/0/0) | random | 1 | 1 | 2 | 2 | 0 | 0 | 0 | 8 | 8 | 8 |
| message fix (3/0/0) | boundary | 0 | 1 | 1 | 2 | 0 | 0 | 0 | 10 | 10 | 10 |
| message fix (3/0/0) | static | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 12 | 12 |
| Expected | uniform | 0.564 | 0.994 | 1.326 | 1.589 | — | — | — | — | — | — |
| inferred (2/0/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 5 | 2 | 2 |
| inferred (2/0/0) | masked | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 5 | 2 | 2 |
| inferred (2/0/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 5 | 2 | 2 |
| inferred (2/0/0) | random | 0 | 2 | 2 | 2 | 0 | 0 | 0 | 4 | 4 | 4 |
| inferred (2/0/0) | boundary | 1 | 2 | 2 | 2 | 0 | 0 | 0 | 3 | 3 | 3 |
| inferred (2/0/0) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 2 | 2 | 2 |
| Expected | uniform | 1.144 | 1.635 | 1.845 | 1.935 | — | — | — | — | — | — |
| equivalent (0/12/0) | code | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 12 | 12 |
| equivalent (0/12/0) | masked | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 12 | 12 |
| equivalent (0/12/0) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 12 | 12 |
| equivalent (0/12/0) | random | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 48 | 48 |
| equivalent (0/12/0) | boundary | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 48 | 48 |
| equivalent (0/12/0) | static | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 48 | 48 | 48 |
| main (2/6/0) | code | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 32 | 8 | 8 |
| main (2/6/0) | masked | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 32 | 8 | 8 |
| main (2/6/0) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 32 | 8 | 8 |
| main (2/6/0) | random | 0 | 1 | 2 | 2 | 0 | 0 | 0 | 29 | 29 | 29 |
| main (2/6/0) | boundary | 0 | 2 | 2 | 2 | 0 | 0 | 0 | 28 | 28 | 28 |
| main (2/6/0) | static | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 29 | 29 | 29 |
| Expected | uniform | 0.717 | 1.086 | 1.297 | 1.433 | — | — | — | — | — | — |
| confirm (3/6/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 33 | 9 | 9 |
| confirm (3/6/0) | masked | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 33 | 9 | 9 |
| confirm (3/6/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 33 | 9 | 9 |
| confirm (3/6/0) | random | 1 | 2 | 2 | 2 | 0 | 0 | 0 | 31 | 31 | 31 |
| confirm (3/6/0) | boundary | 1 | 1 | 1 | 2 | 0 | 0 | 0 | 33 | 33 | 33 |
| confirm (3/6/0) | static | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 33 | 33 | 33 |
| Expected | uniform | 0.992 | 1.543 | 1.874 | 2.090 | — | — | — | — | — | — |
| current (2/9/1) | code | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 11 | 11 |
| current (2/9/1) | masked | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 11 | 11 |
| current (2/9/1) | shuffled | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 13 | 13 |
| current (2/9/1) | random | 0 | 1 | 2 | 2 | 0 | 0 | 0 | 41 | 41 | 41 |
| current (2/9/1) | boundary | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 38 | 38 |
| current (2/9/1) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 38 | 38 | 38 |
| Expected | uniform | 1.144 | 1.635 | 1.845 | 1.935 | — | — | — | — | — | — |

| Subset | Unique to code vs union | Lost vs union | Code vs signature only (+/−) | Free valid / hit / report | Rule pre / post / faithful / verified |
|---|---:|---:|---|---|---|
| confirm | 0 | 1 | 0/0 | 0/0/0 | 0/0/0/0 |
| current | 0 | 0 | 0/0 | 2/1/1 | 0/0/0/0 |
| equivalent | 0 | 0 | 0/0 | 0/0/0 | 0/0/0/0 |
| history | 0 | 3 | 0/0 | 0/0/0 | 0/0/0/0 |
| inferred | 0 | 1 | 0/0 | 0/0/0 | 0/0/0/0 |
| main | 0 | 2 | 0/0 | 0/0/0 | 0/0/0/0 |
| message fix | 0 | 2 | 0/0 | 0/0/0 | 0/0/0/0 |

## DS

| Subset (+ / − / excluded) | Policy | 1 | 2 | 3 | 4 | Exact | Reports | Raw FP | Slots | Calls | Withheld |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| history (5/12/0) | code | 2 | 2 | 2 | 2 | 0 | 0 | 11 | 62 | 17 | 0 |
| history (5/12/0) | masked | 2 | 2 | 2 | 2 | 0 | 0 | 12 | 62 | 29 | 0 |
| history (5/12/0) | shuffled | 2 | 2 | 2 | 2 | 0 | 0 | 12 | 62 | 17 | 0 |
| history (5/12/0) | random | 1 | 3 | 4 | 4 | 0 | 0 | 12 | 60 | 60 | 0 |
| history (5/12/0) | boundary | 1 | 3 | 3 | 4 | 0 | 0 | 12 | 61 | 61 | 0 |
| history (5/12/0) | static | 2 | 2 | 2 | 2 | 0 | 0 | 12 | 62 | 62 | 0 |
| Expected | uniform | 1.708 | 2.629 | 3.172 | 3.523 | — | — | — | — | — | — |
| message fix (3/0/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 9 | 3 | 0 |
| message fix (3/0/0) | masked | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 9 | 5 | 0 |
| message fix (3/0/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 9 | 3 | 0 |
| message fix (3/0/0) | random | 1 | 1 | 2 | 2 | 0 | 0 | 0 | 8 | 8 | 0 |
| message fix (3/0/0) | boundary | 0 | 1 | 1 | 2 | 0 | 0 | 0 | 10 | 10 | 0 |
| message fix (3/0/0) | static | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 12 | 0 |
| Expected | uniform | 0.564 | 0.994 | 1.326 | 1.589 | — | — | — | — | — | — |
| inferred (2/0/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 5 | 2 | 0 |
| inferred (2/0/0) | masked | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 5 | 3 | 0 |
| inferred (2/0/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 5 | 2 | 0 |
| inferred (2/0/0) | random | 0 | 2 | 2 | 2 | 0 | 0 | 0 | 4 | 4 | 0 |
| inferred (2/0/0) | boundary | 1 | 2 | 2 | 2 | 0 | 0 | 0 | 3 | 3 | 0 |
| inferred (2/0/0) | static | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 2 | 2 | 0 |
| Expected | uniform | 1.144 | 1.635 | 1.845 | 1.935 | — | — | — | — | — | — |
| equivalent (0/12/0) | code | 0 | 0 | 0 | 0 | 0 | 0 | 11 | 48 | 12 | 0 |
| equivalent (0/12/0) | masked | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 48 | 21 | 0 |
| equivalent (0/12/0) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 48 | 12 | 0 |
| equivalent (0/12/0) | random | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 48 | 48 | 0 |
| equivalent (0/12/0) | boundary | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 48 | 48 | 0 |
| equivalent (0/12/0) | static | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 48 | 48 | 0 |
| main (2/6/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 5 | 29 | 8 | 0 |
| main (2/6/0) | masked | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 32 | 14 | 0 |
| main (2/6/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 6 | 29 | 8 | 0 |
| main (2/6/0) | random | 0 | 1 | 2 | 2 | 0 | 0 | 6 | 29 | 29 | 0 |
| main (2/6/0) | boundary | 0 | 2 | 2 | 2 | 0 | 0 | 6 | 28 | 28 | 0 |
| main (2/6/0) | static | 1 | 1 | 1 | 1 | 0 | 0 | 6 | 29 | 29 | 0 |
| Expected | uniform | 0.717 | 1.086 | 1.297 | 1.433 | — | — | — | — | — | — |
| confirm (3/6/0) | code | 1 | 1 | 1 | 1 | 0 | 0 | 6 | 33 | 9 | 0 |
| confirm (3/6/0) | masked | 2 | 2 | 2 | 2 | 0 | 0 | 6 | 30 | 15 | 0 |
| confirm (3/6/0) | shuffled | 1 | 1 | 1 | 1 | 0 | 0 | 6 | 33 | 9 | 0 |
| confirm (3/6/0) | random | 1 | 2 | 2 | 2 | 0 | 0 | 6 | 31 | 31 | 0 |
| confirm (3/6/0) | boundary | 1 | 1 | 1 | 2 | 0 | 0 | 6 | 33 | 33 | 0 |
| confirm (3/6/0) | static | 1 | 1 | 1 | 1 | 0 | 0 | 6 | 33 | 33 | 0 |
| Expected | uniform | 0.992 | 1.543 | 1.874 | 2.090 | — | — | — | — | — | — |
| current (2/9/1) | code | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 44 | 11 | 0 |
| current (2/9/1) | masked | 2 | 2 | 2 | 2 | 0 | 0 | 9 | 38 | 14 | 0 |
| current (2/9/1) | shuffled | 0 | 0 | 0 | 0 | 0 | 0 | 9 | 44 | 11 | 0 |
| current (2/9/1) | random | 0 | 1 | 2 | 2 | 0 | 0 | 9 | 41 | 41 | 3 |
| current (2/9/1) | boundary | 2 | 2 | 2 | 2 | 0 | 0 | 9 | 38 | 38 | 0 |
| current (2/9/1) | static | 2 | 2 | 2 | 2 | 0 | 0 | 9 | 38 | 38 | 0 |
| Expected | uniform | 1.144 | 1.635 | 1.845 | 1.935 | — | — | — | — | — | — |

| Subset | Unique to code vs union | Lost vs union | Code vs signature only (+/−) | Free valid / hit / report | Rule pre / post / faithful / verified |
|---|---:|---:|---|---|---|
| confirm | 1 | 2 | 0/1 | 0/0/0 | 0/0/0/0 |
| current | 0 | 2 | 0/2 | 0/0/0 | 0/0/0/0 |
| equivalent | 0 | 0 | 0/0 | 0/0/0 | 0/0/0/0 |
| history | 1 | 3 | 1/1 | 0/0/0 | 0/0/0/0 |
| inferred | 0 | 1 | 1/1 | 0/0/0 | 0/0/0/0 |
| main | 0 | 1 | 1/0 | 0/0/0 | 0/0/0/0 |
| message fix | 1 | 2 | 0/0 | 0/0/0 | 0/0/0/0 |

## Resource use for all 29 owners

Full four-slot lanes were precomputed, even after the first counterexample. Selection costs and rule/JSON diagnostics are separate. Matched time is for all six channels together. Wall time includes loading and overhead. Per-channel padded cost is identical within each model. The three fixed inputs policies use 638, 609 and 669 forced tokens per channel respectively, counted inside the 1,508 decoding positions. Clock values are observations from one machine.

| Model | Padded per lane | Steps per lane | Load s | Six lanes s | JSON s | Rules s | Revision s | Wall s | Peak GiB | Paired audit wall s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Q7 | 36132 | 1508 | 17.51 | 103.57 | 10.23 | 3.98 | 0.80 | 136.70 | 5.94 | 66.41 |
| Q1 | 36132 | 1508 | 7.04 | 64.47 | 2.96 | 20.74 | 6.84 | 102.70 | 1.35 | 19.99 |
| DS | 42507 | 1508 | 6.24 | 63.52 | 10.44 | 20.68 | 27.33 | 129.24 | 1.43 | 18.98 |

All non-neural selectors together took 0.0707 s with shared caching. The instrumented auditor took 6.000 s including builds and retries. Executing 45 independent binaries took 9.373 s including process launch, excluding compilation. These are full-panel checks, not interactive per-query latencies.

## Secondary analysis only

The same proposed x and y are kept. Letters give O/M/B/? in that order. Drift compares the original generation with the split replay in a different batch. Ties use the lower vocabulary ID. The paired contrast uses the very same pass for both encodings. Exact clause requires naming exactly the violated set.

| Model | Lane | N | Split | Canonical | Changed | Ties split / canonical | Drift |
|---|---|---:|---|---|---:|---|---:|
| Q7 | code | 116 | 0/0/0/116 | 6/0/107/3 | 113 | 0 / 4 | 0 |
| Q7 | all | 696 | 0/0/0/696 | 52/0/636/8 | 688 | 0 / 30 | 0 |
| Q1 | code | 116 | 0/0/0/116 | 0/0/116/0 | 116 | 0 / 0 | 0 |
| Q1 | all | 696 | 0/0/0/696 | 4/6/686/0 | 696 | 0 / 1 | 0 |
| DS | code | 116 | 55/1/60/0 | 55/1/60/0 | 0 | 17 / 17 | 7 |
| DS | all | 696 | 480/10/201/5 | 480/10/201/5 | 0 | 88 / 88 | 27 |

| Model | Subset | Arm | Canonical reports | Exact clause | Raw FP | Withheld |
|---|---|---|---:|---:|---:|---:|
| Q7 | history | code | 3 | 0 | 5 | 1 |
| Q7 | history | masked | 3 | 1 | 5 | 1 |
| Q7 | history | shuffled | 2 | 0 | 8 | 0 |
| Q7 | history | random | 2 | 0 | 12 | 0 |
| Q7 | history | boundary | 2 | 0 | 12 | 0 |
| Q7 | history | static | 0 | 0 | 12 | 0 |
| Q7 | current | code | 2 | 0 | 2 | 2 |
| Q7 | current | masked | 2 | 0 | 1 | 2 |
| Q7 | current | shuffled | 1 | 0 | 2 | 0 |
| Q7 | current | random | 0 | 0 | 9 | 0 |
| Q7 | current | boundary | 0 | 0 | 9 | 0 |
| Q7 | current | static | 0 | 0 | 9 | 0 |
| Q1 | history | code | 0 | 0 | 12 | 0 |
| Q1 | history | masked | 0 | 0 | 11 | 0 |
| Q1 | history | shuffled | 0 | 0 | 7 | 0 |
| Q1 | history | random | 0 | 0 | 12 | 0 |
| Q1 | history | boundary | 0 | 0 | 12 | 0 |
| Q1 | history | static | 0 | 0 | 12 | 0 |
| Q1 | current | code | 0 | 0 | 9 | 0 |
| Q1 | current | masked | 0 | 0 | 9 | 0 |
| Q1 | current | shuffled | 0 | 0 | 4 | 0 |
| Q1 | current | random | 0 | 0 | 9 | 0 |
| Q1 | current | boundary | 0 | 0 | 9 | 0 |
| Q1 | current | static | 0 | 0 | 9 | 0 |
| DS | history | code | 0 | 0 | 11 | 0 |
| DS | history | masked | 0 | 0 | 12 | 0 |
| DS | history | shuffled | 0 | 0 | 12 | 0 |
| DS | history | random | 0 | 0 | 12 | 0 |
| DS | history | boundary | 0 | 0 | 12 | 0 |
| DS | history | static | 0 | 0 | 12 | 0 |
| DS | current | code | 0 | 0 | 8 | 0 |
| DS | current | masked | 0 | 0 | 9 | 0 |
| DS | current | shuffled | 0 | 0 | 9 | 0 |
| DS | current | random | 0 | 0 | 9 | 3 |
| DS | current | boundary | 0 | 0 | 9 | 0 |
| DS | current | static | 0 | 0 | 9 | 0 |

## Reassigning full-code probes

Assign different donor owners to all positive targets, without replacement, allowing the original pairing. Donor owners can have repeated sequences. Every assignment has equal weight. The histograms count assignments at 0, 1, … hits. This descriptive sensitivity check reuses the same programs.

| Model | Group | Budget | Own | Reassigned mean | Histogram |
|---|---|---:|---:|---:|---|
| Q7 | history | 1 | 2 | 2.000 | [0, 0, 742560, 0, 0, 0] |
| Q7 | history | 2 | 3 | 2.706 | [0, 0, 218400, 524160, 0, 0] |
| Q7 | history | 3 | 3 | 3.000 | [0, 0, 0, 742560, 0, 0] |
| Q7 | history | 4 | 3 | 3.000 | [0, 0, 0, 742560, 0, 0] |
| Q7 | current | 1 | 0 | 0.000 | [110, 0, 0] |
| Q7 | current | 2 | 2 | 2.000 | [0, 0, 110] |
| Q7 | current | 3 | 2 | 2.000 | [0, 0, 110] |
| Q7 | current | 4 | 2 | 2.000 | [0, 0, 110] |
| Q1 | history | 1 | 1 | 1.000 | [0, 742560, 0, 0, 0, 0] |
| Q1 | history | 2 | 1 | 1.000 | [0, 742560, 0, 0, 0, 0] |
| Q1 | history | 3 | 1 | 1.000 | [0, 742560, 0, 0, 0, 0] |
| Q1 | history | 4 | 1 | 1.000 | [0, 742560, 0, 0, 0, 0] |
| Q1 | current | 1 | 2 | 2.000 | [0, 0, 110] |
| Q1 | current | 2 | 2 | 2.000 | [0, 0, 110] |
| Q1 | current | 3 | 2 | 2.000 | [0, 0, 110] |
| Q1 | current | 4 | 2 | 2.000 | [0, 0, 110] |
| DS | history | 1 | 2 | 2.000 | [0, 0, 742560, 0, 0, 0] |
| DS | history | 2 | 2 | 2.000 | [0, 0, 742560, 0, 0, 0] |
| DS | history | 3 | 2 | 2.000 | [0, 0, 742560, 0, 0, 0] |
| DS | history | 4 | 2 | 2.000 | [0, 0, 742560, 0, 0, 0] |
| DS | current | 1 | 0 | 0.000 | [110, 0, 0] |
| DS | current | 2 | 0 | 0.000 | [110, 0, 0] |
| DS | current | 3 | 0 | 0.000 | [110, 0, 0] |
| DS | current | 4 | 0 | 0.000 | [110, 0, 0] |
