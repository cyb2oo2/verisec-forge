# verisec · Which two examples should a verifier ask for?

[中文与审稿](README.md) · [Interactive replay](explore.html) · [Tables](TABLES.md) · [Every call and original assertion](CASES.md) · [Reproduce](REPRODUCE.md)

**When the later implementation was among the rivals, greedy target information gain resolved 22 of 28 new inputs. A 7B selector with the same deterministic decoder resolved 16. When rivals were derived solely from the earlier implementation, only three of the 22 changed targets had a correct prediction available.** The two model-nominated corrections that worked on their selected calls broke down on disjoint inputs.

## Task and chronology

The frame of 429 package names yielded 387 after normalization against earlier cohorts including the previous study's entire sampling frame. We obtained 300 Git histories. We screened 231 candidate test/function changes across 64 repositories, manually picked 31 independently loadable projects and split them by owner before observing any results. This was a convenience sample. No control for upstream forks or pretraining exposure is guaranteed.

We reserved one old example and two separate targets per project. One target appeared in later tests and one was an old agreement control. At most six other concrete calls were presented in hash order. A credit bought the recorded developer expectation for a question, never for either target. The second choice could depend on the first reply. No actual users were contacted. This retrospective use of later tests cannot show what could have been discovered before the change. See the [plan](PLAN.md), [cohort](SCREEN.md), [pre-score definitions](METHOD.md) and [rendering record](RENDER.md).

Of 31 revision pairs, two lacked an available ordinary earlier target and one used a truthiness assertion whose message argument did not bind the exact output. We retained these exclusions. In the 28 eligible projects from 22 owners, six added calls agreed across versions. The remaining 22 separated into seven historical repairs, ten extensions and five uncertain changes after review of the revisions. All seven repairs were in the main set. The nine owner-held-out projects provide behavioral confirmation only.

## What the questions identify

Closed mode includes the old and later implementations, input adapters and guarded switches between versions. Old-only mode removes the later functions and every hypothesis depending on them. Both modes use only candidates matching the public example. Programs with the same prediction vector for the current task share a row. The model sees anonymous agreement classes within columns. The deterministic decoder eliminates inconsistent rows after each purchased answer. A correct resolution requires surviving candidates to agree on one available output equal to the hidden developer label. A unanimous value can still be wrong if the family omits the true behavior.

| Selector, closed mode | After one | After two | Changes resolved / 22 | Repairs / 7 |
| --- | ---: | ---: | ---: | ---: |
| Exact random expectation | 8.17 | 11.93 | 6.53 | 2.03 |
| Lexical | 13 | 20 | 14 | 4 |
| Structural | 17 | 21 | 15 | 4 |
| Target information gain | 20 | 22 | 16 | 4 |
| Uniform two-step planner | 20 | 22 | 16 | 4 |
| Qwen Coder 7B | 15 | 16 | 10 | 2 |
| Qwen Coder 1.5B | 12 | 16 | 10 | 3 |
| DeepSeek Coder 1.3B | 10 | 13 | 7 | 1 |
| Qwen 7B without forecast table | 12 | 15 | 9 | 2 |
| Qwen 7B without call text | 11 | 16 | 10 | 3 |

Four cases were already resolved, 16 needed at least one reply, two needed two and six could not be resolved with any subset of the menu. The primary matched comparison of 7B versus gain had zero wins, six losses and 22 ties. The two-sided sign test changed from p = 0.03125 at project level to p = 0.0625 with equal-weight owner aggregation. Main was 9/19 versus 14/19 and confirmation 7/9 versus 8/9. The small confirmation difference does not establish population superiority.

The [fixed ranking control](FEEDBACK.md) gave 18 resolutions to the 7B model's initial two best choices, versus 16 when reselecting. Changing the menu and the answer together cannot isolate learning from feedback. Only one of 31 projects admitted a controlled first answer switch with disjoint optimal follow-ups. It was an excluded case, kebab-case, and Q7 chose the same second question twice. No strong evidence for adaptive benefit. On the separate final readout for all 28 added inputs the 7B model always answered agreement, losing the ten justified alarms. This calibration failure limits any general claim about reasoning.

## Missing hypotheses and apparent corrections

In old-only mode, 7B and gain each resolved two changes including one historical repair. The 7B selector also incorrectly certified seven earlier results, compared with three for gain. On the 28 stable old controls both raised zero false alarms but deferred 10 and 12 times respectively. The controls were selected for agreement. No production false-alarm inference follows. Among the seven repairs, gain found another directly failing input in five projects, compared with four for 7B. A failing example is valuable even when it cannot establish the precise required answer on a different input.

The 7B model also nominated three out of twelve executable input policies using only an old excerpt and a public example, without seeing the target. Two changed targets had a correct forecast among the nominees compared with 0.75 in expectation over uniform triples. All twelve fixed adapters plus information gain resolved both too. This is bounded selection from supplied rules. The two apparent successes did not survive a stronger generalization test.

- Converting exponential notation through a number passed 23 additional developer examples and 16 short-mantissa probes. It lost precision on all 16 long-mantissa probes. Exact decimal expansion of a string is an extra analyst requirement.
- Trimming all whitespace passed the remaining developer example for trailing newline removal. It failed 64 of 72 probes including 32 on which both historical versions were correct.

We committed a [post-result validation plan](HOLDOUT.md) before testing the new grids. An additional 550 held-out developer checks agreed with the later version in 22 projects. Combined with all menu answers, they resolved one more closed case. For the old-only family the status of every target remained unchanged. Twenty-one banks were refuted, three settled on a wrong output, three were correct and one remained ambiguous. A larger bank or new questions may change these conclusions.

**Review · 4/10, reject.** Screening 5, replay 7, hypothesis modeling 5, feedback evidence 5, model contribution 3, stress tests 6. The practical result is an auditable example planner with an explicit refutation state. A future evaluation should reward a new candidate only when it recovers from refutation and preserves unrelated behavior on independent evidence.
