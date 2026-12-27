# verisec · The same program can satisfy one contract and violate another

[Protocol](PLAN.md) · [Full report in Chinese](README.md) · [All tables](TABLES.md) · [Reproduce](REPRODUCE.md) · [Downloadable inspector](explore.html)

## Question

Hold a real implementation, its input and its returned value fixed. Switch which of two equally authoritative rules applies. Can a model reliably distinguish conformance, violation, missing evidence and conflicting evidence? Can it independently identify the required result without seeing what the function actually returned?

We selected one documented Python function from each of 24 distinct package projects outside the prior index. Each had three fixed executions. One follow-up preserved the output, the other changed it. The counterfactual policies were written by the investigators. They do not describe defects reported by package authors. No repair patch, future release or fix was used. We committed the design before collecting new source and pinned the measurement before predictions. Sixteen primary projects and eight confirmation projects were evaluated without feedback. The same three local NF4 checkpoints were used throughout.

## Findings

- Direct, four-way evaluation required all four contracts to be classified correctly in both display orders. **All three checkpoints passed zero of 32 primary and zero of 16 confirmation focal edits.** Zero of 24 projects passing even one focus has a Wilson 95% upper bound of 13.8%. More observations per project do not supply additional independent projects.
- Qwen2.5-Coder 7B gave 107/384 correct decisions. On the 96 violations it flagged 49. On 96 conforming traces it flagged 42. It made definitive judgments in 188/192 ambiguous situations, including 63/64 on confirmation projects. Four missing-evidence items received the right refusal. No conflict item did.
- The 7B model passed both determinate cases in both orders on 6/48 focal edits. It got 50/96 raw output comparisons and 115/192 individual source interpretations right. Composing these answers with a fixed verifier yielded 3/48 complete sets. Providing correct observations yielded 4/48, while providing correct applicable constraints yielded 22/48. Under an exploratory exchange of the two color names, all three original successes disappeared and two different ones appeared.
- With code and outputs present, 103/192 determinate judgments were right. With code and inputs only this was 92/192. With inputs and function name only it was 102/192. Paired project sign tests did not establish a reliable implementation-reading benefit.
- Under a single explicit domain rule, 7B selected the right concrete output in 35/48 binary choices and correctly switched values under opposing requirements in 11/24 projects. This included 9/16 primary and 2/8 confirmation projects. In the multi-source diagnostic the same model simultaneously gave the right verdict and independent expected-value answer on 13/192 questions. No project had all eight right. This within-sample supplement was specified during inference before scoring.
- A literal parser solves the controlled grammar exactly. The result is a diagnostic of a particular decision interface. It does not establish a general incapacity of language models, especially untested larger ones.

In the worked example, Werkzeug formats a 7.5 second duration as the string 7. The fixed result conforms when fractional seconds are discarded and violates the alternative rounding policy. Determinism alone leaves the value open. Two simultaneously active but incompatible rounding policies require a conflict refusal. Q7 picked the correct value under each single rule but asserted conformance in all eight multi-source presentations.

The measurements support keeping contract applicability, actual output comparison and the decision to abstain as separately auditable obligations. A useful next test would let a model request one missing piece of evidence and measure whether it changes its judgment only when the decisive information arrives.
