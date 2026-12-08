# Postmortem: the 10,000-payment soak stalled

Date: 2026-12-07. Environment: the local kind cluster (one Docker VM, 4 GB, shared with three MongoDB
replicas, Kafka, PostgreSQL and Vault) on a MacBook, payments of £10 to Stripe's test mode, 8 at a time.
Nothing was paid twice or to the wrong account at any point; this is about throughput and false alarms.

## What happened

| Time (UTC) | Event |
|---|---|
| 15:44 | First attempt starts. Filing the 10,000 invoices (records, evidence, mandates) slows steadily. |
| 17:07 | Stopped after 82 minutes, still filing: policy rulings exceed the executor's 5 s timeout; the Kubernetes control plane restarts. |
| 17:10 | Second attempt, after three fixes (below). Invoices filed in about 5 minutes; payments at about 12 a second. |
| 17:44 | Payments slow again; MongoDB transactions take about 2 s. The load tool is stopped; payments already proposed keep settling. |
| 18:10 | Check: all 10,000 settled, none in flight; Stripe's own records hold each action once; no incidents. |

## Causes

1. **A ruling loaded every payee's trusted account.** To find one payee's account, each ruling fetched the
   newest 5,000 account anchors for all payees. Time grew with the number of payees, and a payee past the
   5,000th would have lost its trusted account and been refused. *Fixed:* a ruling fetches only the payee
   its action names (`TestManyPayeesKeepTheirTrustedAccount`).
2. **Two lookups had no index:** the sequence rule ("a payee change shortly before a payment") scanned every
   recent action, and the stop check scanned its collection. *Fixed:* indexes on `actions(action.tool,
   created_at)` and `stops(who)`.
3. **Every payment to one payee wrote that payee's record twice** (a reader count, incremented on reserve and
   decremented on settle), and MongoDB aborts conflicting transactions instead of queueing them. With all
   10,000 payments to one payee, that document serialised the run. *Fixed* in ADR 0001: payments only read
   the payee's version, and every send checks it; model-checked in TLA+.
4. **Still shared:** the fund balance and the daily-limit counters are written by every payment. ADR 0002
   puts holds behind an interface with a TigerBeetle backend (about 1.5–1.8× on one hot fund locally); it is
   not yet in the commit path.

## What helped

- Payments are idempotent end to end (the action id is Stripe's Idempotency-Key), so stopping and
  restarting the load never risked a double payment.
- The per-payment reconciliation and Stripe's own list let the run be checked after the fact.

## What did not help

- The first payee-account fix was found by reading MongoDB's slow-query log by hand. The alerts covered
  payments stuck in flight, not slow rulings. *Done:* `SlowRulings` alerts when 95% of rulings take over a
  second.
- The local VM is a single 4 GB machine; the control plane's restarts under load are an artefact of that,
  and the throughput figures are not capacity figures.

## Before and after

| | Before | After |
|---|---|---|
| Filing 10,000 invoices | not finished after 82 min | about 5 min |
| Payee record written per payment | twice | never (read and version-checked) |
| Account anchors read per ruling | up to 5,000 | at most 100, for one payee |
| Proposals per second (8 at a time, one payee) | about 12, then slowing | 87 (3,000 payments, all settled in 3 min) |
| Paid twice, by Stripe's records | none | none |
