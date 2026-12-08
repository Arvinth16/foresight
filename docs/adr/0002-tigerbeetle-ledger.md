# ADR 0002: money holds behind an interface, with a TigerBeetle backend not yet in the commit path

Status: proposed, 2026-12-07

## Context

After the payee fix (ADR 0001) every payment still writes documents all payments share: the fund's
balance and the daily-limit counters (all payments today, this agent today, this account today). In
MongoDB those are hot documents: conflicting transactions abort and retry rather than queue.

## What exists now

`src/funds` defines the four operations the executor needs from money (hold across a fund and its limits,
settle, release, deposit) with two backends passing the same checks (`tests/funds`):

- `funds.Mongo`: the executor's current behaviour, as standalone code.
- `funds.TigerBeetle` (build tag `tigerbeetle`): each fund and limit is an account that may not go below
  zero; a hold is one linked batch of pending transfers (fund, then each limit's pence and count), all or
  nothing; settle posts it, release voids it, and every id derives from the hold id, so retries are safe.

On one hot fund (2,000 holds and settles, 16 workers) TigerBeetle did 236–245 a second against MongoDB's
132–162, with no failures and exact balances (`results/ledger_bench.txt`).

## Why it is not in the executor yet

1. Atomicity across two systems. Today a payment's hold, intent and phase change commit in one MongoDB
   transaction. With TigerBeetle the hold commits there and the intent in MongoDB. The plan: create the
   pending hold first (idempotent by action id), then the MongoDB transaction; recovery voids any pending
   hold whose action has no intent after a grace period, and a hold for an intent that exists is never
   voided by recovery. That rule needs its own TLA+ model before it carries money.
2. Build: the TigerBeetle Go client needs cgo; the service image is a static cgo-free build. It needs a
   cgo build for linux/arm64 and amd64 and a base image with libc.
3. Operations: TigerBeetle wants a 3- or 6-replica cluster on dedicated storage, which the 4 GB local
   Kubernetes VM cannot hold beside MongoDB, Kafka, Postgres and Vault.

## Decision

Keep MongoDB in the commit path. Keep the interface and both backends tested so the switch is a backend
change, made after the cross-system recovery rule is modelled and the build supports cgo.
