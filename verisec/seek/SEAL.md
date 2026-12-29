# Before executing the twelve reserved snapshots

The manifest of the predictions is [forecasts.lock.json](forecasts.lock.json). The hash of that file is `eb6538f1cfadd5144098b92073e480313534447cd794402d2a6dd55f1decd1da`. All 2,324 forecast records were checked against the independently reconstructed source views before this commit. Verify this stage with `python -B -S verisec/seek/verify.py --sealed-only`. Rebuilding the views permits rehashing the prompts too.

The seventeen historical pairs have already been screened by execution. The separation in time concerns only the twelve reserved implementations. The model has not seen the results in either channel. This is an investigator commitment with public Git timestamps, not an independently administered blind trial.
