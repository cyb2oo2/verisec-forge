# Can a model judge a call without predicting its return?

[中文与详细审稿](README.md) · [All tables](TABLES.md) · [Authors and calls](CASES.md) · [Offline browser](explore.html) · [Reproduction and external answers](REPRODUCE.md)

**Follow-up.** Free responses below inherited the checkpoint repetition penalty of 1.1. A [paired decoding audit on the next study](../resume/ENGLISH.md) set only that parameter to 1.0. The 7B model recovered 46/96 returns and 23/96 joint answers, with 56/96 contradictions and 48/96 verdicts correct. The original scores are retained as run-specific results.

Qwen2.5-Coder 7B Instruct correctly judged 48/96 claims on held-out Python calls, predicted 29/96 actual returns and got **both right on 11 calls**. Its verdict and independently generated number contradicted each other on 67 calls. The last two counts come from a post-score consistency audit. They reproduced without batching. When a trusted interpreter supplied the answer in the prompt, the model got all 96 comparisons right.

## Design

Our [prior study](../invariance/ENGLISH.md) showed that even a visually identical short answer could change its score when token boundaries changed. We removed the numeric prefix, used ordinary English, checked whole-candidate likelihood including the end token, and asked independent, claim-free integer questions. Each chat saw one call. There was no conversational carryover.

The [source plan](PLAN.md) targets a convenience sample of public Python exercise repositories. Start with 332 distinct repositories, apply earlier-source and owner filters and take 160 in fixed hash order. Of 406 candidate declarations from 107 owners, 371 were eligible. A different bounded signature excluded 22, missing state coverage excluded eight and execution or type checks excluded five. We used small declarations without importing upstream projects. The original executable statements, transformed declarations and independent finite specifications agreed on all 1,024 length-five arrays over 0 to 3 for the selected functions. We repeated 122,880 calls after rebuilding the 60 sources. A separate CPython line-event observer reproduced the recorded states of all 240 study calls without inserting a callback into the loop.

Each block crosses two different implementations with two permutations of the same numbers. Both outputs trade places on either exchange. With the same proposed result in all four cells, truth balances within every row and column. A valid decision based only on source or only on input must score exactly half. Joint shortcuts remain possible. The text control uses token one- to three-grams crossed with positional input and claim features.

Diagnostic probes used 144 calls from 36 owners and six algorithm families. Evaluation used 96 calls from 24 other owners and six disjoint algorithm families. Owners, normalized functions and exact inputs were held apart. Each of the 12 project pairs contributes two blocks. The test families cover container area, trapped water, maximum non-adjacent sum, longest increasing subsequence, longest increasing run and maximum contiguous product. The study team used known executions to construct the contrasts. The test concerns concrete returns. There are no defect labels or previously unseen training-data guarantees.

[Design and scoring freeze](https://github.com/cyb2oo2/verisec-forge/commit/f3c96ca0ab797b845f470ab23e967f75b577b6b2) preceded inference. We committed [recordings](https://github.com/cyb2oo2/verisec-forge/commit/65b92771cea38138dc2e4b082ec426ffd330206a) locally before fitting probes, then published them with the report. Checkpoints were frozen at NF4 with BF16 compute. We read the final prompt position before generation. Primary depth was three quarters. Linear ridge used training-only centering and scaling. The numeric probe had no claim. Refitting after removing all target labels, families and traces reproduced predictions and all 512 training sign controls.

## Planned measurements

| Qwen 7B channel | Correct /96 | Axis exchanged /96 | Perfect blocks /24 |
|---|---:|---:|---:|
| Natural Yes or No | 48 | 48 | 0 |
| Whole candidate | 49 | 47 | 0 |
| Generate integer then compare | 49 | 47 | 0 |
| Text interaction baseline | 49 | 47 | 0 |
| Primary frozen-state probe | 48 | 48 | 0 |
| Interpreter result supplied, natural | 96 | 0 | 24 |
| Interpreter result supplied, whole candidate | 95 | 1 | 23 |

The primary probe corrected eight whole-candidate errors while introducing nine. Its two-sided matched-versus-exchanged sign tail across 4,096 whole-pair flips was 1.000. Training pair label flips averaged 47.73 correct, with an add-one upper tail of 0.530. The [predeclared criterion](PROTOCOL.md) for transferable hidden recovery failed. These results cannot establish that no useful information exists elsewhere in the network.

The first, second and final loop observations were correct on 27, 24 and 25 calls. The first disagreement occurred at those positions on 69, 17 and seven calls respectively. Three calls passed all four integer questions. The observations are answers to separate prompts. They give no causal localization of latent computation. The final observed value equals the return on 94/96 calls. The primary integer probe got 33/96, or 33/88 for digits available in training. The final layer got 42/96 as an exploratory result.

The three calibration gates passed for 7B. Qwen 1.5B passed only the number gate, with 20/96 exact returns and 96 affirmative direct judgments. DeepSeek-Coder 1.3B failed all gates. Its 96 invalid free verdicts and 96 invalid integers preclude a meaningful ranking. See [counts, errors and timing](TABLES.md) for all comparisons, including failed channels. The three main runs took 196.80 seconds combined on one RTX 4070 Ti, including loading.

## Exploratory checks and internal review

A constant prediction of 3, the training mode, scored 38/96. Only 13 of 24 blocks and six of 12 project pairs showed a positive whole-candidate score contrast after canceling additive row and column biases. Only two blocks ranked both true cells above both false cells. Giving the return explicitly separated all 24. The unpadded 7B rerun took 231.04 seconds. It changed two whole-candidate decisions and three first-state answers, with no changes in direct words, open returns or primary probe verdicts.

**5/10, Reject.** Sampling and crossing 6, reliability 5, execution and representation evidence 5, reproducibility 8. There are only 12 pairs, repeated algorithm templates, potential prior exposure, one fully calibrated checkpoint and no causal intervention. This study offers a portable measurement check. It cannot rank model families, establish general reasoning failure, or determine whether an observed behavior violates a contract.

The next discriminating test would intervene on reachable intermediate states before a common suffix. Compare correct, alternative, irrelevant and absent state information on fresh functions. Include both cases where the changed state matters and cases where it is overwritten. This would distinguish following an external assertion from using it to compute subsequent behavior.
