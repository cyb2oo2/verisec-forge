# Reproducing intent recovery

## Offline scoring

From the repository root, with CPython 3.11 or 3.13, no packages, credentials, network or GPU needed.

```sh
python -B -S verisec/intent/verify.py
python -B -S verisec/intent/publish.py --check
```

The first command checks source commitments, cohort aliases, prompt identities, coverage, input overlap, raw proposal parsing, voting and paired statistics. It replays deterministic analysis from logged outputs. The second checks the tables, ledger and offline viewer byte for byte. Open `explore.html` locally. Run `python -B -S verisec/intent/measure.py` for new host timings. This does not rerun the network or reviewed source.

## Provenance

Local Git order records separate work products. The public push happened after completion. Treat these as a documented workflow, not a public preregistration. One researcher handled sampling, old evidence selection, manual anchor transcription, pre-repair support judgments and later witness interpretation. No unseen outcome was used for tuning. Future information about which symbols were touched was used for localization.

| Commit | Boundary |
|---|---|
| `d4f9520` | Pre-screen plan |
| `2e50bb1` | Project IDs, source hashes, prompts, baselines, interpreter, scoring and splits |
| `6d3e6b8` | Novel inputs before inspecting generated answers |
| `38c4f05` | All primary completions |
| `b2053be` | Supplementary plan after noticing response failures |
| `33c13b2` | Both support audits and all proposals before repair inspection |
| `c9e8ebb` | Executions and eligibility before scoring |
| `bfe542d` | Primary scores and later sensitivity plan |
| `6824c4e` | Developer-test replay, clock and transfer diagnostics |

[pool.json](pool.json) retains the screening ledger, revision and shard hashes. [projects.json](projects.json) binds each project to a shard, one-based row, base commit, file hashes and inclusive line ranges. [CASES.md](CASES.md) links to the historical sources. The original code and complete dataset remain with the [upstream projects](CASES.md) and [Nebius SWE-rebench](https://huggingface.co/datasets/nebius/SWE-rebench/tree/89cdfbab4ab1bd8f5a658bb212d1b63624f4f881). No full source archives, model weights or credentials are needed for offline scoring. Upstream data, fixtures and checkpoints retain their own terms.

## Optional source replay

Use a disposable environment with no secrets. The optional replay executes named hash-verified upstream definitions and two reviewed upstream test sets. It is not a sandbox. Never execute unknown patches, model text or unreviewed test suites. Use a fresh working directory for caches. Do not pass `--record`. The two Parquet test shards may already be present locally. Downloading GitHub raw sources and two codeload snapshots requires network access.

Reference environment is Windows x64, CPython 3.13.14. Install into an isolated virtual environment. Old packaging goes in a separate target directory for vpip. The replay inserts the specified directories into its own process only. Run each command from the repository root.

```sh
python -m pip install requests pyarrow==23.0.1 numpy==2.4.4 pandas==3.0.2 python-dateutil==2.9.0.post0 six==1.17.0
python -m pip install --target outputs/intent_v1/deps Babel==2.17.0 pytz==2025.2
python -m pip install --target outputs/intent_v1/bitdeps hwtypes==1.4.7 packaging==21.3
python -B -X utf8 verisec/intent/evidence.py outputs/intent_v1/base --fetch
python -B -X utf8 verisec/intent/rebuild.py outputs/intent_v1 data/raw/probes_v1 --fetch
python -B -X utf8 verisec/intent/auxiliary.py outputs/intent_v1 data/raw/probes_v1
python -B -X utf8 verisec/intent/replay.py outputs/intent_v1
python -B -X utf8 verisec/intent/history.py outputs/intent_v1 data/raw/probes_v1
python -B -X utf8 verisec/intent/transfer.py outputs/intent_v1
python -B -X utf8 verisec/intent/clock_check.py outputs/intent_v1
```

Reconstruction validates the old and new Git blob prefixes and full file hashes, including four companion files. Timing fields are excluded from live output comparisons. Historical debug prints from striprtf may be visible. The replay loads reviewed function bodies, selected constants and helpers. It does not build 27 original applications.

**Adapters.** The declared interface lists the argument order and JSON projection. Iterators are materialized, dates and times use ISO strings, timedeltas use seconds and arrays use lists. The darker helper gets empty new ranges. The named weekday is Wednesday. The moved ruterstop function and the new packaging Version adapter are selected on the new side. Type-check and export decorators are omitted from isolated definitions. The rac_aspace resource exposes fields and a JSON accessor, so this case cannot support claims about the original object model. The locust call takes integer histogram keys, while the frozen rule receives JSON string keys. Six stable human-rule alarms are attributable to this mismatch. No outcome-dependent rule repairs.

**Independent replay.** [history.py](history.py) binds every file used to a precommitted revision and a recorded content hash. It runs the complete striprtf conversion module with its old test files plus the developer regression. For REANA it imports only the target and its datetime dependency into the old test module with the added regression. Its live clock is independent of the deterministic clock used for primary scoring. The prior running-workflow test patches time itself. It also counts exact search terms in specified text extensions, not arbitrary semantic equivalents. The timing and variant studies were designed after scoring. They add no independent sample size.

## Optional model regeneration

Use a separate GPU environment. See [models.json](../models.json) for exact checkpoint IDs and revisions. The run used PyTorch 2.11.0+cu130, Transformers 5.4.0, tokenizers 0.22.2, bitsandbytes 0.50.0 and accelerate 1.13.0. Make each snapshot available in the local cache or set `VERISEC_Q7`, `VERISEC_Q1` and `VERISEC_DS` to its directory. Source fetching above can stop after evidence.py. Generation uses local files only. It never needs the future dataset.

```sh
python -B verisec/intent/generate.py Q7 outputs/intent_v1/base --out rerun
python -B verisec/intent/generate.py Q1 outputs/intent_v1/base --out rerun
python -B verisec/intent/generate.py DS outputs/intent_v1/base --out rerun
python -B verisec/intent/probe.py outputs/intent_v1/base --out rerun/probe.json
```

Results go to `verisec/intent/rerun`. Each file is written once. Compare prompt hashes, generated text and statuses independently. Quantization, kernels and tokenization can change generations. The recorded support judgments apply only to the original responses. Do not merge fresh predictions into these results. Order of the official cohort, measurement boundaries, status definitions and exclusions are documented in [PLAN.md](PLAN.md), [PROTOCOL.md](PROTOCOL.md), [BLIND.md](BLIND.md), [SENSITIVITY.md](SENSITIVITY.md) and [AUDIT_PLAN.md](AUDIT_PLAN.md).
