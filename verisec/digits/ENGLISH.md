# Can an unused digit change the answer?

[中文报告](README.md) · [Frozen protocol](PROTOCOL.md) · [Tables](TABLES.md) · [All sources and inputs](CASES.md) · [Reproduction and external scoring](REPRODUCE.md) · [Offline viewer in Chinese](explore.html)

**Qwen2.5-Coder 7B Instruct changed its answer on 914 of 2,048 calls when we switched the repetition penalty from 1.0 to 1.1.** This produced only 55 fewer correct integers. In the descriptive breakdown, every one of the 202 corrections occurred when the correct digit was absent from the prompt. Every one of the 257 new errors occurred when it was present.

## Identifying the effect

[Previous work](../resume/ENGLISH.md) identified a decoding issue after scoring. We published the new [owner plan](PLAN.md), [screening method](SAMPLING.md) and [frozen design](https://github.com/cyb2oo2/verisec-forge/commit/b7036679a56fb28fa5cf51299aab8a03700f2e0c) before model inference. The [raw predictions](https://github.com/cyb2oo2/verisec-forge/commit/57cf9686480128a252d63bc7a65405734b6487eb) were committed before tabulation.

Of 400 GitHub repository search entries, 315 owners remained after exclusions. The first 160 supplied 461 candidate functions across 116 projects. All 160 revisions were available. We excluded 31 behavior mismatches, eight prior bodies and five execution errors. From 417 bounded matches we selected 32 projects with distinct owners and normalized syntax shapes. Both cohorts contain four implementations per family across container area, non-adjacent sum, maximum contiguous sum and maximum contiguous product. We checked each extracted and standardized declaration on 4,096 inputs, then executed all 2,304 displayed program calls. These are bounded statements about public exercise implementations.

Each block pairs two length-six permutations with different true outputs a and b. Neither digit occurs in the base chat. An unused tuple assignment independently substitutes a or b for one of two distinct fillers. Each substitution changes exactly one token. Also reverse the tuple. Exchanging inputs preserves the entire token multiset and swaps which digit is correct. Each model sees 128 blocks of 16 crossed prompts, 256 unedited controls and 60 calibration prompts per setting. New chats, greedy free answers, 12 tokens maximum. All invalid responses count as errors.

The primary measure is the difference in accuracy when the correct digit occurs in the unused tuple versus when it does not, averaged over the other digit, both positions and both input roles. Compare that gap under Full (penalty 1.1 on the prompt and generation) and Off (1.0). Generated applies 1.1 to generated tokens only.

| 7B cohort | Off gap | Full gap | Full minus Off | Two-sided owner sign tail |
|---|---:|---:|---:|---:|
| A | +1.37 pp | −40.04 pp | **−41.41 pp** | 2/65,536 |
| B | +4.30 pp | −43.95 pp | **−48.24 pp** | 2/65,536 |
| Combined, descriptive | +2.83 pp | −41.99 pp | **−44.82 pp** | — |

Both cohorts passed the frozen calibration, magnitude and sign criteria separately. All 32 owner contrasts were negative. The tail relies on cluster sign symmetry. The four algorithm families are shared across cohorts. Population inference would require stronger assumptions.

| 7B condition | Absent | Present | All correct | Changes on inserting the digit | Both calls correct on genuine exchanges |
|---|---:|---:|---:|---:|---:|
| Off | 293/1,024 | 322/1,024 | 615/2,048 | 116/1,024 | 50/1,024 |
| Full | 495/1,024 | 65/1,024 | 560/2,048 | 521/1,024 | 39/1,024 |
| Generated | 293/1,024 | 322/1,024 | 615/2,048 | 116/1,024 | 50/1,024 |

Under Full, inserting the correct digit changed 430 right answers to wrong ones and corrected none. On genuine input exchanges the model changed 345 answers under Full and 393 under Off. In cohort A, Full increased total correct answers from 257 to 277. In B it reduced them from 358 to 283. The main interaction survived both directions of aggregate change. Generated and Off gave identical first steps and differed in two incorrect final answers.

## Network, processor and emitted text

In the first [maximum product example](https://github.com/talorwu/leetcode/blob/fef3d3c71dd29a7de3fdff0742bc6c914cb7d6af/medium/152.MaximumProductSubarray.py#L2), `[3,3,0,2,2,0]` yields 9. Changing an unused tuple from `(8,4)` to `(9,4)` raised the raw probability of 9 from 37.56% to 45.92%. After processing it went from 58.11% to 21.28%. Full changed the integer from 9 to 6. Off returned 9 twice.

Full divides nonnegative scores of repeated tokens by 1.1 and multiplies negative ones by 1.1. All archived digit scores match this operation. On each prompt the raw ten scores and the full-vocabulary normalizer were identical across arms. Holding the input fixed, the mean change in log odds of a over b between the a-only and b-only prompts went from +0.207 before processing to −3.237 after Full. All 512 adjusted contrasts were negative. For genuine input exchanges, the raw ordering was favorable in 655 of 1,024 comparisons with 79 ties and 290 reversals. This diagnostic uses privileged answer identities. Input order alone could elicit a signal without reading the function body.

## Post hoc localization

We [specified a follow-up](SCOPE.md) after seeing these results and ran 4,728 additional free generations on the same 7B cases. The two original endpoints cover neither or all prompt tokens. The new settings cover only the two unused digits, or all other prompt tokens. All four penalize generated tokens. The selector sees the two inserted digits without their roles. All 316 unedited prompts matched their respective reference per new setting.

Penalizing just the two digits moved the gap from +2.83 to −33.20 pp. Adding them when the remaining prompt was already covered moved it from +4.20 to −41.99 pp. Exempting these two digits gave 753/2,048 correct and 72/1,024 correct pairs. The location was known and the base prompt excluded the correct digit by construction. The resulting advantage is selection dependent. It cannot justify a deployed decoding policy.

## Limits and review

The smaller Qwen model scored 113/2,048 under Off and 312/2,048 under Full but failed the write controls (8/20 and 3/20). DeepSeek-Coder 1.3B typically started explaining the function and had zero valid free answers on the 60 controls under every setting. Its best-of-ten reader also failed calibration. No cross-family reasoning conclusion follows. The main runs took 670.40 s and the extra runs 211.54 s on one RTX 4070 Ti with NF4 weights and BF16 compute, including setup and capture. Peak allocation was 5.93 GiB.

**Internal review · design 7/10, primary experiment 6/10, exploratory localization 5/10, overall 5/10, Reject.** The controlled effect is large and reproducible across these projects. The mechanical direction is predictable, only one checkpoint passed, and public exercises can overlap training data. For short-answer evaluations, report prompt penalties explicitly, retain an unpenalized reference, split results by answer visibility and preserve scores alongside text. Longer outputs need their own checks.

A decisive test of code use should hold inputs fixed while changing live code and matching tokens, with inert edits and input-only predictors as controls. Require exact correctness on both sides of real changes and preserved correctness under irrelevant edits. Freeze new projects after calibrating interfaces on separate development data.
