# Reproducing the revision study

Run from the repository root. No external package is needed for offline replay. Keep the whole `verisec` directory. Model weights and upstream packages are not redistributed. The upstream maintainers produced the changes and tests. See [the ledger](CASES.md).

## Offline, Python 3.11 or 3.13

```sh
python -B -S verisec/revise/verify.py
python -B -S verisec/revise/report.py --check
python -B -S verisec/revise/publish.py --check
python -B -S verisec/revise/check_rule.py --case Ordinal --history
python -B -S verisec/revise/check_rule.py --case Pluralize --arm refute
```

The verifier checks immutable bytes, owner assignment and exclusion, replay predicates, absence of future rows from the blind selection, label permutation inversion, all budgets, keys and recomputed metrics. It checks 576 prompt digests without upstream sources and all 3,037 when supplied with the sources. Offline scoring uses redacted parent views and the stored calls. The 54 masking checks intervene on one added row or hidden answer at a time. They verify this packet builder, not absence of memorization.

Use `check_rule.py --file checks.json --expr "x.strip().upper()"` on a JSON list such as `[{"x":[" ab "],"y":"AB"}]`. Arguments are positional, named x, y, z in the expression. The checker interprets a bounded AST directly. Outputs are integers or strings. Refusal, syntax errors and execution failures are separated from an incorrect value. A surviving expression is only consistent with the supplied checks. The historical option is for auditing published cases.

## Independent Git and Go replay

Tested on Windows with Python 3.13, requests, Git, and Go 1.25.5. Use a new directory. The Go command can be on PATH or installed at `outputs/go/bin/go.exe` when using the paths below. The replay compiles reviewed, pinned upstream packages or focused functions as native code. Run it in an isolated development environment you trust. It does not execute model-generated source. Go module downloads and cgo are disabled.

```sh
python -B verisec/revise/restore.py outputs/revision-check
python -B verisec/revise/verify.py --sources outputs/revision-check
```

`restore.py` fetches the ten exact commits to bare repositories and checks their parents and subjects. `panel.py` extracts literal tests with source digests. It compiles either the focal declarations or package files alongside a typed driver. Go strings are transported as bytes. Invalid UTF-8 remains a byte object, never silently converted to a correct string. The excluded negative split reproduces a panic. The other nine cases have 243 checks run twice on each side. The replay also checks the parent rewrite family, proposed test outcomes, transport audit and all prompt digests. A new checkout of the ten commits passed this path. This is a targeted replay, not a complete upstream test suite.

To recreate blind packets locally after fetching sources, run `python -B verisec/revise/panel.py outputs/revision-check` and then the following. The packet is written to a scratch directory, never over the sealed files.

```sh
python -B -c "import sys;sys.path.insert(0,'verisec/revise');from split import *;d=Path('outputs/revision-check');m,v,y=split(json.loads((d/'audit.json').read_bytes()));require(digest(m,v,y)==read('panel.digest.json'),'panel');(d/'blind.json').write_bytes(encode(v))"
```

`sources.txt`, `development.json` and the Python history scripts document the withdrawn screen. `fresh.txt`, `frame.json` and `go_screen.py` document the later frame. Archived tips are commitments. Cloning today's heads will not reproduce a historical screen. The shortlist was purposive, not automatically sampled from all eligible commits. The ten selected changes have fully pinned reproduction.

## New local inference

Fixed [model revisions](../models.json) are resolved from `models/<basename>/<revision>` or the Hugging Face snapshot directory. Environment overrides are `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS`. No model downloads occur in the runner. Reference runtime was RTX 4070 Ti, Python 3.13.14, torch 2.11.0+cu130, transformers 5.4.0, tokenizers 0.22.2, accelerate 1.13.0 and bitsandbytes 0.50.0. All use NF4 weights, BF16 compute, SDPA, one greedy sequence and a common token budget per action. Neither numerical nor timing identity across hardware is assumed.

Run the blind phase for all three model keys first, each in a new session. Replace Q7 with Q1 and DS. Each destination below is relative to `verisec/revise`. Do not point new runs at `raw`. Recorded data already exist there and overwriting is refused.

```sh
python -B verisec/revise/infer.py Q7 blind outputs/revision-check ../../outputs/new-runs
python -B verisec/revise/infer.py Q7 canary outputs/revision-check ../../outputs/new-runs
python -B verisec/revise/infer.py Q7 judge outputs/revision-check ../../outputs/new-runs
python -B verisec/revise/cross.py Q7 outputs/revision-check ../../outputs/new-cross
```

The optional commands collect new observations. Offline reproduction scores the frozen records. The judge checks the original `forecasts` lock. New replication runs need their own commitments before any claims of prospective separation. `cross.py` uses the same three-arm readout engine, hence the `canary` subdirectory inside the separately named cross output.

## Audit trail

The commits are ordered local evidence, pushed together. They are not external preregistration timestamps. The first Python frame was withdrawn before model inference.

- [Initial plan](https://github.com/cyb2oo2/verisec-forge/commit/cb85c5c) and [independence amendment](https://github.com/cyb2oo2/verisec-forge/commit/7344e23)
- [Eligibility and split](https://github.com/cyb2oo2/verisec-forge/commit/211ac6e) and [scoring lock](https://github.com/cyb2oo2/verisec-forge/commit/5239585)
- [Sealed parent-only forecasts](https://github.com/cyb2oo2/verisec-forge/commit/006fa40) and [same-input diagnostic](https://github.com/cyb2oo2/verisec-forge/commit/5a97837)
- [Observed results and post-hoc interface audit](https://github.com/cyb2oo2/verisec-forge/commit/d0c7126)

`raw/blind`, `raw/canary`, `raw/judge` and `raw/cross/canary` contain model generations or scores, input digests, actual token counts, batch costs and environment metadata. `probes.json` contains frozen strict probe outcomes and typed rewrite behavior hashes. `format.json` contains exploratory wrapper recovery. `results.json` keeps project, split, measurement and cost breakdowns. `cases.json` retains provenance. `inputs.json` omits the upstream code. `answers.json` records the historical return ledger.

The initial family and diagnostic variants are not fitted. Their identity membership is an observational statement on a finite panel. Query failure includes no usable output, so a separate executable-mismatch count is necessary. Parent-only held-out totals exclude the whole feedback pool, even for unused choices. The final direct score never substitutes an external comparison or a post-hoc cleaned label for a model decision.
