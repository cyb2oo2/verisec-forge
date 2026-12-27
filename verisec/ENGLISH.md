# verisec · Can a model tell that a normal return is wrong?

[Full report in Chinese](README.md) · [Tables](TABLES.md) · [Reproduce](REPRODUCE.md) · [Protocol](PROTOCOL.md)

A useful test needs an input and a defensible expectation. We isolate the second by sharing a six-call execution slate across all policies. The task is to propose a property of one return and a relation between two returns under a chosen transformation, or abstain. A restricted interpreter checks proposals on one version at a time. A separate scorer checks whether the exact obligation that failed now passes across the repaired slate.

We studied ten historical pairs from [Nebius SWE-rebench](https://huggingface.co/datasets/nebius/SWE-rebench). None of their normalized repository names appears in our previous project index. We used two historical exceptions and eight silent changes. The latter contain five direct comparisons, two component proxies and one interface extension. The model saw an interface, two transformations and manually grounded notes from pre-change documentation, assertions, callers and a companion parser. It never saw the implementation, patch, new tests or outcomes. The researcher selecting tasks and building the adapters saw the repairs. The repairs are scoped negative controls. This is a retrospective diagnostic with no claim of prospectively discovering defects.

## What survived the controls?

|Full-evidence arm|Silent detections /8|Misses /10|Alarms on repairs /10|Certified reports / all reports|
|---|---:|---:|---:|---:|
|Static shape and exceptions|1|7|0|3/3|
|Analyst with repair knowledge|3|5|0|5/5|
|Primary open generation, each checkpoint|0|10|0|No reports|
|Static plus gated proposals|1|7|0|3/3|
|Exploratory, Qwen 7B expression completion|0|10|2|0/4|
|Exploratory, Qwen 7B menu|0|10|8|0/14|
|Exploratory, Qwen 1.5B menu|5|5|4|5/12|
|Exploratory, DeepSeek 1.3B menu|1|9|6|1/12|

Only one of 60 full-evidence lines in the primary arm passed syntax and binding validation. This interface cannot separate general reasoning from output formatting. A conditional expression in the analyst rule also fell outside the interpreter. An explicitly post-hoc rewrite adds one analyst detection. We retained the original numbers.

In the menu diagnostic the 1.5B checkpoint selected invariance under the first transformation ten times. Hiding or mismatching the evidence preserved the same five detections. After reversing transformation order it still picked the first transformation ten times. Silent detection fell to 2/8 and false alarms rose to 8/10. A post-hoc rule checking for a nonnegative numeric output and equality after the first transformation exactly recovered its original detected projects and false alarms. This rival explanation warrants an independently preregistered replication.

Every full-evidence menu source choice pointed to the interface. The verification gate suppressed all language-model additions. The hybrid matched static performance and gained zero detections. Citation presence is a weak proxy for support. Absence of measured benefit here does not identify a general limit on language models.

The Wilson 95% interval for 5/8 is 30.6–86.3%. Zero observed false alarms in ten repairs still permits an upper bound of 27.8%. Eight further input slates test within-project stability. They do not increase the independent sample size. One 1.5B detection coexists with a different false rule on the repair, leaving four cleanly distinguished pairs.

The primary slate required 120 calls, 0.619 ms inside the local adapters. Ten full-evidence requests cost 6.67 s for open 7B generation or 5.44 s for 1.5B menu scoring, with different input token counts. All runs used one RTX 4070 Ti, 4-bit NF4 weights and BF16 compute. No frontier model or full-project CI cost was measured.

The durable deliverable is a replayable counterexample to attributing detection gains to code comprehension without testing the ordering of transformations. The next test should randomize positions in advance and change the specification independently of the interface under blind task construction.
