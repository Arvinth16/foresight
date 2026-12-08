# ADR 0001: payments check the payee's version instead of counting readers

Status: accepted, 2026-12-07

## Context

A payment reads its payee's record (the trusted account) and must never be sent to details an
administrator has since changed. Until now the executor enforced that with a reader count: reserving a
payment incremented `readers` on the payee's record, settling or releasing it decremented it, and an
administrator's change waited while `readers > 0`.

That made every payment to one payee write the same MongoDB document twice. In the 10,000-payment soak
(`results/soak.txt`) all payments went to one payee; MongoDB aborts a conflicting transaction rather than
queueing it, transactions slowed to about 2 seconds, and throughput fell off. It also meant a stuck
payment could block an urgent change of a compromised account for as long as the payment stayed stuck.

## Decision

A payment only reads its payee. Reserving it records the version it read (the intent already stored
every record's version); it takes no lock on the payee and writes nothing to it. An administrator's
change bumps the version and waits only for a write lock (a payee being changed by another action).

Before every send attempt the executor rereads the payee (`readsChanged` in `src/engine/execute.go`):

- unchanged and not being changed: send;
- being changed by another action: try again later (the attempt is retried after the lease);
- changed, and this is the first attempt: nothing has reached the bank, so the money is released and the
  agent is told to propose again;
- changed on a later attempt: an earlier order may have reached the bank, so the payment is parked for
  two people to check, and is never re-sent to the old details.

## Consequences

- Payments to one payee no longer contend on its document; the administrator's change is never blocked.
- The guarantee changes shape. Before: a change waited until no payment relied on the old details. Now:
  nothing is sent to details that changed after the payment was ruled on. The check and the send are a few
  microseconds apart; a change landing between them is ordered after that payment, exactly as if it had
  arrived a moment later.
- A payee change while a payment is retrying parks that payment for people rather than settling it.

## Evidence

- TLA+ (`tla/Commit.tla`): the reader count is replaced by the version check. With it, TLC checks every
  invariant over 27,074,436 distinct states; with `CheckBeforeSend = FALSE` it finds an order sent after
  the payee changed (`results/tla_without_version_check.txt`). The model's one step for "check and send"
  is the simplification noted above.
- Tests (`tests/engine/pay_test.go`): `TestPayeeChangeBeforeTheFirstSend`, `TestPayeeChangeAfterAnAttempt`,
  `TestPaymentsToOnePayeeDoNotWriteIt`.
- Mutation: removing the check (`payee version checked before sending` in `scripts/mutate.py`) is caught.
