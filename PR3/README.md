# WebhookGuard PR3 local source and evidence

This package is a local, proof of concept used in CS 6727. It does not connect to live payments, a WooCommerce store, or a real payment-provider account. The wire format uses experimental `X-Webhook-*` headers, not Stripe's production signature format.

Requirements: Python 3.10 or later and standard-library modules only.

## Run the experiments

From the extracted directory:

```bash
python3 run_experiments.py --out evidence_pr3_regression_new
python3 pr3_targeted_checks.py
```

The first command runs the original 17-case HTTP regression set. The second exercises three targeted JSON parsing cases over localhost HTTP.

## PR3 change

`webhookguard_server.py` adds strict parsing for duplicate JSON object keys and non-finite numeric constants on the guarded path. The rest of the existing PR2 flow remains intact. `webhookguard_server_pr2.py` contains the unmodified receiver for comparison only.

## Evidence captured November 12, 2026

- `evidence_pr3_regression/summary.json` and `scenario_results.csv`: 17/17 developer-authored guarded scenarios matched expected state/fulfillment. Concurrent copies: baseline 12 fulfillment actions; guarded receiver 1.
- `evidence_pr3_regression_run.txt`: verbatim console output of the regression run.
- `evidence_pr3_targeted_run.txt`: 3/3 targeted parser checks passed, including rejection of duplicate JSON keys and NaN.
