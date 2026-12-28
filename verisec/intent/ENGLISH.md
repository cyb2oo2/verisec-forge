# verisec · What can an oracle learn before seeing a failure?

[Chinese study and reviews](README.md) · [Results and costs](TABLES.md) · [Every inclusion and exclusion](CASES.md) · [Reproduction](REPRODUCE.md)

**Zero incremental, evidence-supported model discoveries in two verified wrong-return cases.** In 27 fresh projects, only two met the frozen direct, normal-return and assertion-replay criteria. Neither had a paired model detection even without the grounding filter. A descriptive Wilson interval for 0/2 spans 0 to 65.8%. General improvements over static systems remain unresolved.

## The question

Can a reader predict what must be true from pre-change documents, historical tests and call sites before seeing either execution, the issue or the repair? Each model must name a visible source, give an input-only guard and a Boolean on the result, or abstain. An interpreter rejects arbitrary code. A strict discovery requires an alarm on the old return and a pass on the correction for the same input and check. An incremental discovery also needs support in the cited span, no alarms on available within-project stability controls and no alarm by either baseline. The source audit happened before the repairs were opened. It yielded no fully supported primary rule. The raw paired endpoint is therefore especially important.

The frame is two [Nebius SWE-rebench](https://huggingface.co/datasets/nebius/SWE-rebench) test shards. Researchers localized changed symbols, consulted old code and manually chose windows. Mechanical screening knew some later test references. This is retrospective evaluation of known changes with unknown outcomes at proposal time. It does not estimate how often a system would find bugs in an arbitrary project. Prior study aliases were excluded. Pretraining overlap is unknown.

Of 70 original spans in 60 files, 25 are docstrings, four manual excerpts, 21 historical tests or fixtures and 20 callers. Twelve projects include all three categories. Hand-transcribed examples supply 67 anchors across 16 projects. Qwen2.5-Coder 7B is primary. The 1.5B checkpoint and DeepSeek Coder 1.3B provide replications. All three ran full, interface-only and unrelated evidence conditions with one greedy attempt per condition. Inputs and scoring were sealed before evaluation. Static induction over examples, nearest-example retrieval and a separately reported human baseline share exactly the same target calls with the models. The hybrid only adds a 7B check that passes a relevant anchor and contradicts none. It changed **zero of 324 decisions** relative to induction. Inference cost is additional.

## Two apparent wins

- [REANA](https://github.com/reanahub/reana-client/pull/701) continued counting after a stop. Nearest-example retrieval found 71 seconds in a finished job with identical timestamps but a different endpoint key. It happened to be right. All six stable inputs on that project triggered alarms. With a translated start time, retrieval achieved 0/9 paired hits and flagged eight healthy controls.
- After inspecting syntax failures but before opening fixes, we locked a supplementary study with a prefilled assertion per individual source. Of 70 extra attempts, 49 parsed and five had sufficient support. Its only paired hit was an unsupported upper limit of one day for REANA. A correct 170,001-second job failed. Replaying the **same** stopped job shows that a 72-second wrong return is accepted one second after stopping. The check only starts alarming 86,330 seconds after stopping. This separates reading the workflow state from reacting to a large number.

[striprtf](https://github.com/joshy/striprtf/pull/54) silently returned garbled Chinese text. Neither shape tests nor the generated self-reference can adjudicate character decoding. An independent runner executed the new developer tests on both revisions. Both direct regressions failed before and passed after. All 38 prior tests in scope passed before, 37 passed after. The historical striprtf patch raised TypeError in an existing French text test with an explicit encoding. This additional observation is outside the model score and says nothing about present releases.

## Limits and reviewer decision

On repaired witnesses the 7B model and hybrid gave no usable verdict. On 144 novel unchanged normal returns the 7B model alarmed 11 times with 45 decisions, versus six alarms and 86 decisions for induction. These are stability controls with no guarantee of correctness. Six of the human baseline's 13 stable alarms came from JSON key conversion in the locust adapter. The original score is retained. On the broader set of six ordinary before/after projections, including disputed or indirect cases, there is still no paired model hit.

Only nine of 27 primary 7B answers parsed. Two were explicit abstentions. The 1.5B model had two parseable answers and 16 refusals. All DeepSeek responses failed the single-line format. Output compliance, insufficient evidence and reasoning cannot be cleanly separated. No validated gold labels for correct refusal exist here. Fresh project names, an 18/9 split and frozen predictions cannot compensate for two qualifying positives or analyst adjudication without independent reviewers.

**Self-review 4/10, reject.** Keep the reproducible counterexamples. Next, arrange blinded independent assessments of evidence sufficiency before testing more model families. Establish which old observations distinguish rival interpretations and measure evidence availability, retrieval and contract synthesis separately.
