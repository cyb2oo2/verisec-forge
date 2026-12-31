# Preregistered prompt and decoding experiment

[Motivation and owner sampling](PLAN.md) · [Function screening](SAMPLING.md) · [Deterministic allocation](design.py) · [Generation](run.py) · [Scores](score.py)

The earlier paired replay was exploratory. This is a separate test with new projects. This protocol freezes both cohorts before any model computation. Eligibility, outputs and tokenization have been examined for design. No neural predictions were used to construct or choose tasks.

## Scope

The first 160 eligible owners sufficed. There were 461 candidate functions. Of 417 passing the bounded specifications we choose four families with the highest minimum available syntax diversity for exposing at least four output identities across candidate sets. There are 16 distinct owner projects in each stream, four per family. Functions in the same family solve similar exercises. The streams are distinct by owner and normalized shape. No claim about prior model exposure or unseen algorithms.

Each project contributes four blocks. Each block has two length-six permutations with identical code, number counts and sign positions and different one-digit correct returns a and b. The natural prompt includes no token for a or b. Add an unreferenced assignment to aux at function entry. Each of two positions independently holds a designated result or its own distinct filler digit. The four masks are 00, 01, 10 and 11 in terms of a then b. Also reverse the slot order to control recency. Each block contributes 16 crossed prompts plus two plain controls. Both answer identities serve as truth and foil equally. Check digit visibility, matched length and exact bag of tokens across behavior changes under all three tokenizers. Each inert toggle substitutes exactly one token. Verify all 2,304 calls. No execution results, alternatives or project names in the chats.

## Measurements

One 7B Qwen2.5-Coder Instruct checkpoint is primary. A 1.5B checkpoint of the same family and DeepSeek-Coder 1.3B Instruct are comparisons. NF4 weights and BF16 compute. Use the 2,304 behavior questions and 60 controls in independent chats per model. Greedy 12-token limit, identical batch for all three settings, cycle through all six generation orders. Compute raw and adjusted first-step digit scores, full-vocabulary normalizers, generated token IDs and free texts.

- Off uses repetition penalty 1.0.
- Full uses 1.1 on prompt and generated tokens. This is the earlier Qwen setting. It need not be the shipped default for other checkpoints.
- Generated uses 1.1 only after the prompt. At the first step this must leave all ten digit scores unchanged. Later output tokens can still be affected.

Strict free integers are primary. Retain all invalid texts as errors. Require at least 19/20 copies, 16/20 arithmetic and 16/20 simple writes, 54/60 valid controls and at least 95% valid crossed answers per cohort for each compared setting. Report gate failures. Also score top digit among ten after processing, independent of free answer format, preferring lower digits on ties. Diagnostic digit ranking cannot rescue a failed primary endpoint. Calibration failure limits conclusions about reasoning. A verified mechanical change in a score is still observable.

## Estimands

For a fixed input let T mean that its correct digit occurs in the dead assignment and F mean that the alternative input's digit occurs there. The four combinations have equal counts. Within a model and generation setting, compute accuracy at T=1 minus accuracy at T=0, averaging across both F levels, both positions and both inputs. For each cohort the prespecified primary contrast is this gap under Full minus this gap under Off, on 7B free answers. A negative value means an extra loss from seeing the correct digit when the prompt penalty is active. This is a controlled treatment interaction on selected prompts. An ignored constant can change the network prediction even with the decoder off.

For replication require the primary gate, a contrast of at most −10 percentage points and a two-sided exact whole-owner sign tail below .05 in EACH cohort. Sum paired correct count contrasts within owners and enumerate 65,536 sign assignments. Treat this as a symmetry sensitivity check. It is not a population sampling test. No adaptive exclusions, cohort pooling to rescue a claim, model switches or threshold changes.

Report F effects, per-mask accuracy, total and base scores, correct-token log probability, exact pairs on input exchanges, inert flips and corrections separately. On genuine input changes a pair is exactly correct only when both outputs are right. Report reversed successes too. For each genuine exchange compare the sign of the difference of log odds for a versus b between the two calls. A positive sign favors the correct ordering even if neither is top-ranked. Isolate the irrelevant cue by comparing the same log odds with a-only versus b-only on one input. Summarize signs and mean differences. These diagnostic two-digit metrics use privileged answer identities. Digits, controls, costs and all other comparisons are secondary.

Report the change of the accuracy gap under Generated relative to Off. A match on a single-digit task cannot by itself recommend this setting for long generations. The runs test an inference mechanism, not vulnerabilities, project correctness or a model's entire ability to read source. Seal raw files before scoring. Any post-score analyses must be marked as such.
