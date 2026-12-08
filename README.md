# WebhookGuard

A Python proof of concept for securing payment webhook
processing against forged notifications, replay attacks,
duplicate fulfillment, and related input-handling risks.

This project was developed for CS 6727 Cybersecurity
Practicum at Georgia Tech.

## Project stages

### Progress Report 3

[PR3 source code and evidence](PR3/)

Includes the local webhook receiver, baseline comparison,
17-scenario regression testing, targeted parser checks,
and recorded test outputs.

### Progress Report 4

[PR4 source code and evidence](PR4/)

Includes the PR3 implementation, additional adversarial
testing, regression rechecks, concurrency testing,
and recorded outcomes.

## Scope

The implementation uses synthetic data and localhost
HTTP endpoints. No live payment processor or production
customer data is involved.

The signing format is custom and is not compatible
with Stripe-Signature.

All reported results should be interpreted within the
limitations described in the relevant README files.

## Reproduction

Use Python 3.10 or newer.

For PR3:

    cd PR3
    python3 run_experiments.py --out evidence_reproduced
    python3 pr3_targeted_checks.py

For PR4:

    cd PR4
    python3 run_experiments.py --out evidence_reproduced
    python3 pr3_targeted_checks.py
    python3 pr4_adversarial_checks.py

Run each command from the repository root with the
appropriate cd command first.

## Final Project

[Final source code and experimental evidence](FINAL/)

The final implementation includes the original regression
tests, targeted parser checks, boundary tests, paired
baseline and guarded evaluations, concurrency trials,
and process recovery testing.

Reproduction instructions and recorded experimental
results are available in the FINAL directory.

