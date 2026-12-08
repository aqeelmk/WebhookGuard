# WebhookGuard — final evaluation

CS 6727 Cybersecurity Practicum, Fall 2026. A local proof of concept for authenticated payment notifications and safe order-state changes. No live store, provider credential, customer data, or external fulfillment service is used.

## Run
Python 3.10+; standard library only. From `FINAL/`:

```sh
python3 run_experiments.py --out evidence_final/regression
python3 pr3_targeted_checks.py
python3 final_boundary_recheck.py
python3 final_checks.py
```

The last two scripts write JSON into `evidence_final/`. Preserve the supplied evidence before running again, or run in a separate copy. The final script runs paired baseline/guard cases, repeated synchronized bursts, and two process-exit recovery cases. It returns a nonzero status if guarded outcomes, deliveries or recovery assertions fail. All HTTP listeners bind only to 127.0.0.1.

## Recorded results — December 8, 2026

- Regression: 17/17 guarded expected outcomes; 12 repeated deliveries produced 12 baseline fulfillments and 1 guarded fulfillment.
- Targeted parser: 3/3; boundary recheck: 18/18, 82 HTTP requests, 81 application audit records (one oversized body was rejected before policy).
- Eight locally authored, externally grounded paired cases: guard 8/8, baseline 3/8 expected end states.
- Twelve 32-request bursts: three trials for each of two worker counts (8 and 32) and two event patterns (same ID and distinct IDs). 384/384 HTTP responses, one fulfillment in every trial.
- Forced exits before and after commit: 2/2. Both retry paths end paid with one fulfillment. These are single-process crash tests, not power-loss tests.

The original PR4 failure remains in `../PR4/evidence_pr4_initial_32way_failure.txt`. The final listener uses a backlog of 128 rather than the inherited default; this is not proof that backlog alone caused earlier resets. JSON handling now rejects nonfinite float conversions, invalid identifier types, invalid UTF-8 and unpaired surrogate identifiers; hexadecimal signature format is checked before comparison. The baseline still skips authentication and business-state guards, while sharing basic input handling and the listener.

## Evidence

`evidence_final/summary.json`, `case_manifest.json`, `paired_results.json`, `burst_results.json`, `recovery_results.json`, `regression/`, `boundary_recheck/`, and saved console logs. `environment.json` identifies the run environment. `SHA256SUMS` records the delivered code/evidence hashes.

The custom `X-Webhook-*` contract is not `Stripe-Signature`. No genuine provider event, distributed deployment, sustained-load or real downstream effect was tested. The cases are documentation-grounded, not independent third-party penetration tests. Synthetic signing keys in the scripts are test fixtures, not credentials.

