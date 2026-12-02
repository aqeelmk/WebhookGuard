# WebhookGuard PR4 — Local test evidence

This is a controlled, synthetic Python localhost proof of concept for CS 6727. It does **not** use any live payment provider, customer data, or a Stripe webhook endpoint. The custom `X-Webhook-*` signing format is not `Stripe-Signature` compatible.

## Requirements
- Ubuntu, WSL, macOS or Windows with Python 3.10+
- Python standard library only

## Reproduce
Run from the extracted folder:

```bash
python3 run_experiments.py --out evidence_pr4_regression_recheck_new
python3 pr3_targeted_checks.py
python3 pr4_adversarial_checks.py
```

The PR4 script records its case list, case results, and summary under `evidence_pr4_boundary/`. It starts its own loopback server, creates temporary synthetic SQLite records, and exits with a nonzero code on failed assertions.

## Results recorded November 28, 2026
- Original developer-written HTTP regression: **17/17** expected guard states and fulfillment counts. Twelve identical deliveries: baseline **12** fulfillment actions, guarded **1**.
- Three targeted parser checks: **3/3**.
- Post-PR3 boundary/sequence checks: **18/18** locally designed cases, **82** successfully completed HTTP requests. Two 32-request bursts, each with at most **8 concurrent workers**, yielded **1** fulfillment per order.
- **Unsuccessful stress attempt:** two scenarios with 32 simultaneous client workers experienced `Connection reset by peer`; the raw console output remains saved as `evidence_pr4_initial_32way_failure.txt`. The 18/18 figure does not imply that 32 fully simultaneous connections succeeded.

## Evidence integrity and limitations
- `evidence_pr4_regression_recheck/summary.json`: original regression summary rerun Nov 28.
- `evidence_pr4_regression_recheck/scenario_results.csv`: per-scenario baseline and guarded outcomes.
- `evidence_pr4_regression_recheck_run.txt`: console output of the rerun.
- `evidence_pr4_targeted_recheck_run.txt`: three parser checks.
- `evidence_pr4_boundary/frozen_case_list.json`: local boundary test specifications.
- `evidence_pr4_boundary/case_results.json` and `summary.json`: new test outcomes.
- `evidence_pr4_boundary_run.txt`: new test console output.
- `evidence_pr4_initial_32way_failure.txt`: failed full-concurrency attempt.


## Repository contents

This repository contains the Python source code used during PR3 and PR4.

- `webhookguard_server_pr2.py` — earlier receiver implementation retained for comparison.
- `webhookguard_server.py` — receiver implementation used in the later tests.
- `run_experiments.py` — regression test harness.
- `pr3_targeted_checks.py` — targeted parser checks.
- `pr4_adversarial_checks.py` — additional boundary and concurrency tests.

## Evidence files

Saved test evidence, CSV results, JSON results, databases, reports,
and ZIP archives are intentionally excluded from this repository.

The test scripts can be executed locally to regenerate their results.
The test commands above should be run from the repository root.

## Validation scope

The recorded results are from a localhost proof of concept using
synthetic payment events. They demonstrate the behavior of the
implemented controls under the tested conditions.

The tests are not independent security certification and do not
establish production readiness.

The 32-worker-per-burst experiment previously encountered connection
resets. Subsequent bounded-concurrency testing used up to eight
workers at a time.
