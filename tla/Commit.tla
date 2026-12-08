---------------------------- MODULE Commit ----------------------------
(* Foresight's commit protocol for payments (src/engine: reserve, send, settle, release, Sweep, resolve,
   and the administrator's record changes in admin.go).
   Each step that the code runs in one MongoDB transaction is one atomic step here. Workers may stop
   at any point (a step simply never happens), messages to the bank may be delayed, lost or rejected,
   and the bank deduplicates by idempotency key and refuses an order older than MaxAge.
   Unknown outcomes are closed by two people who look at the bank (modelled as truthful at that moment).
   WaitBeforeRelease models the guard on "two people say it never arrived".
   Each action draws on one fund, writes one record (locked while the payment is in flight) and may read
   another. A read takes no lock and writes nothing: the payment remembers the version it read, and
   every send attempt first checks it is unchanged. If the record changed before the first attempt the
   money is released; on a later attempt an earlier order may already have reached the bank, so the
   payment is parked for people. An administrator's change waits only for a write lock.
   CheckBeforeSend = FALSE removes the check, and TLC must then find an order sent after a change.
   One step here is the version check and the send together; in the code they are a few microseconds
   apart, and a change landing between them is ordered after that payment. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Acts, FundNames, Recs, FundOf, WriteOf, ReadOf, Funds, Lease, MaxAge, MaxAttempts, MaxTime, MaxPuts, WaitBeforeRelease, CheckBeforeSend

None == "none"
ASSUME \A a \in Acts : FundOf[a] \in FundNames /\ WriteOf[a] \in Recs /\ ReadOf[a] \in Recs \cup {None} /\ ReadOf[a] # WriteOf[a]

VARIABLES phase, avail, held, paid, bank, net, replies, attempts, lease, sent, now, lock, rseen, ver, seen, puts

vars == <<phase, avail, held, paid, bank, net, replies, attempts, lease, sent, now, lock, rseen, ver, seen, puts>>
recs == <<lock, rseen, ver, seen, puts>>

Init ==
  /\ phase = [a \in Acts |-> "ready"]
  /\ avail = [f \in FundNames |-> Funds] /\ held = [f \in FundNames |-> 0] /\ paid = [f \in FundNames |-> 0]
  /\ bank = [a \in Acts |-> FALSE]          \* the bank holds an effect under this key
  /\ net = {}                               \* orders in flight: [act, at]
  /\ replies = {}                           \* answers in flight: [act, ok]
  /\ attempts = [a \in Acts |-> 0]
  /\ lease = [a \in Acts |-> 0]
  /\ sent = [a \in Acts |-> FALSE]
  /\ now = 0
  /\ lock = [r \in Recs |-> None] /\ rseen = [a \in Acts |-> 0] /\ ver = [r \in Recs |-> 0]
  /\ seen = [a \in Acts |-> 0] /\ puts = [r \in Recs |-> 0]

Free(x) == lock[x] = None
\* the record this action read still has the version it was ruled on
Fresh(a) == IF ReadOf[a] = None THEN TRUE ELSE ver[ReadOf[a]] = rseen[a]
\* and nobody is part-way through changing it
Quiet(a) == IF ReadOf[a] = None THEN TRUE ELSE lock[ReadOf[a]] = None
\* give the records back; Write applies the action's change to its record
Unlock(a, write) ==
  /\ lock' = [lock EXCEPT ![WriteOf[a]] = None]
  /\ ver' = IF write THEN [ver EXCEPT ![WriteOf[a]] = @ + 1] ELSE ver
  /\ UNCHANGED <<rseen, seen, puts>>

\* reserve: one transaction checks the records are free, locks them, holds the money, writes the intent
\* and moves the phase. A record in use means "try again later"; too little money aborts.
Reserve(a) ==
  LET f == FundOf[a]
      w == WriteOf[a]
      r == ReadOf[a]
  IN
  /\ phase[a] = "ready"
  /\ IF avail[f] >= 1
       THEN /\ Free(w) /\ IF r = None THEN TRUE ELSE lock[r] = None   \* TLC splits a disjunction in an action, so guard with IF
            /\ phase' = [phase EXCEPT ![a] = "sending"]
            /\ avail' = [avail EXCEPT ![f] = @ - 1] /\ held' = [held EXCEPT ![f] = @ + 1]
            /\ attempts' = [attempts EXCEPT ![a] = 1]
            /\ lease' = [lease EXCEPT ![a] = now + Lease]
            /\ lock' = [lock EXCEPT ![w] = a]
            /\ rseen' = IF r = None THEN rseen ELSE [rseen EXCEPT ![a] = ver[r]]
            /\ seen' = [seen EXCEPT ![a] = ver[w]]
            /\ UNCHANGED <<paid, bank, net, replies, sent, now, ver, puts>>
       ELSE /\ phase' = [phase EXCEPT ![a] = "aborted"]
            /\ UNCHANGED <<avail, held, paid, bank, net, replies, attempts, lease, sent, now, recs>>

\* the worker holding the lease sends the order once per attempt, with the action as its key, and only
\* while the record it read is unchanged
Send(a) ==
  /\ phase[a] = "sending" /\ ~sent[a] /\ now < lease[a]
  /\ IF CheckBeforeSend THEN Fresh(a) /\ Quiet(a) ELSE TRUE
  /\ net' = net \cup {[act |-> a, at |-> now, rv |-> IF ReadOf[a] = None THEN 0 ELSE ver[ReadOf[a]]]}
  /\ sent' = [sent EXCEPT ![a] = TRUE]
  /\ UNCHANGED <<phase, avail, held, paid, bank, replies, attempts, lease, now, recs>>

\* the record it read changed: before any order went out, give the money back; after, park for people
Stale(a) ==
  LET f == FundOf[a] IN
  /\ CheckBeforeSend /\ phase[a] = "sending" /\ ~sent[a] /\ now < lease[a] /\ ~Fresh(a)
  /\ IF attempts[a] = 1
       THEN /\ phase' = [phase EXCEPT ![a] = "aborted"]
            /\ held' = [held EXCEPT ![f] = @ - 1] /\ avail' = [avail EXCEPT ![f] = @ + 1]
            /\ Unlock(a, FALSE)
       ELSE /\ phase' = [phase EXCEPT ![a] = "unknown"]
            /\ UNCHANGED <<avail, held, recs>>
  /\ UNCHANGED <<paid, bank, net, replies, attempts, lease, sent, now>>

Deliver(m) ==
  /\ m \in net /\ now <= m.at + MaxAge
  /\ bank' = [bank EXCEPT ![m.act] = TRUE]
  /\ net' = net \ {m}
  /\ replies' = replies \cup {[act |-> m.act, ok |-> TRUE]}
  /\ UNCHANGED <<phase, avail, held, paid, attempts, lease, sent, now, recs>>

Reject(m) ==            \* the bank certainly did nothing, and says so
  /\ m \in net /\ ~bank[m.act]
  /\ net' = net \ {m}
  /\ replies' = replies \cup {[act |-> m.act, ok |-> FALSE]}
  /\ UNCHANGED <<phase, avail, held, paid, bank, attempts, lease, sent, now, recs>>

Drop(m) ==              \* lost, or refused as too old: no effect and no answer
  /\ m \in net
  /\ net' = net \ {m}
  /\ UNCHANGED <<phase, avail, held, paid, bank, replies, attempts, lease, sent, now, recs>>

LoseReply(r) ==
  /\ r \in replies
  /\ replies' = replies \ {r}
  /\ UNCHANGED <<phase, avail, held, paid, bank, net, attempts, lease, sent, now, recs>>

\* settle: one transaction, only from "sending" (a late answer for a closed action does nothing)
Settle(r) ==
  LET a == r.act
      f == FundOf[r.act]
  IN
  /\ r \in replies /\ r.ok /\ phase[a] = "sending"
  /\ phase' = [phase EXCEPT ![a] = "settled"]
  /\ held' = [held EXCEPT ![f] = @ - 1] /\ paid' = [paid EXCEPT ![f] = @ + 1]
  /\ replies' = replies \ {r}
  /\ Unlock(a, TRUE)
  /\ UNCHANGED <<avail, bank, net, attempts, lease, sent, now>>

\* a rejection on the first attempt releases the money; later ones prove nothing about earlier sends
Release(r) ==
  LET a == r.act
      f == FundOf[r.act]
  IN
  /\ r \in replies /\ ~r.ok /\ phase[a] = "sending" /\ attempts[a] = 1
  /\ phase' = [phase EXCEPT ![a] = "aborted"]
  /\ held' = [held EXCEPT ![f] = @ - 1] /\ avail' = [avail EXCEPT ![f] = @ + 1]
  /\ replies' = replies \ {r}
  /\ Unlock(a, FALSE)
  /\ UNCHANGED <<paid, bank, net, attempts, lease, sent, now>>

\* Sweep: an expired lease means the worker stopped; retry under the same key, or park as unknown
\* (an unknown action keeps its records locked)
Sweep(a) ==
  /\ phase[a] = "sending" /\ now >= lease[a]
  /\ IF attempts[a] < MaxAttempts
       THEN /\ attempts' = [attempts EXCEPT ![a] = @ + 1]
            /\ lease' = [lease EXCEPT ![a] = now + Lease]
            /\ sent' = [sent EXCEPT ![a] = FALSE]
            /\ UNCHANGED <<phase, avail, held, paid, bank, net, replies, now, recs>>
       ELSE /\ phase' = [phase EXCEPT ![a] = "unknown"]
            /\ UNCHANGED <<avail, held, paid, bank, net, replies, attempts, lease, sent, now, recs>>

\* resolve: two people check the bank. "It happened" settles; "it never arrived" releases the money,
\* which is only safe once no order still in flight could be accepted.
Resolve(a) ==
  LET f == FundOf[a] IN
  /\ phase[a] = "unknown"
  /\ IF bank[a]
       THEN /\ phase' = [phase EXCEPT ![a] = "settled"]
            /\ held' = [held EXCEPT ![f] = @ - 1] /\ paid' = [paid EXCEPT ![f] = @ + 1]
            /\ UNCHANGED avail
            /\ Unlock(a, TRUE)
       ELSE /\ WaitBeforeRelease => now > lease[a] + MaxAge
            /\ phase' = [phase EXCEPT ![a] = "aborted"]
            /\ held' = [held EXCEPT ![f] = @ - 1] /\ avail' = [avail EXCEPT ![f] = @ + 1]
            /\ UNCHANGED paid
            /\ Unlock(a, FALSE)
  /\ UNCHANGED <<bank, net, replies, attempts, lease, sent, now>>

\* an administrator-signed record change, applied by the executor unless a payment holds the write lock
AdminPut(rc) ==
  /\ puts[rc] < MaxPuts /\ Free(rc)
  /\ ver' = [ver EXCEPT ![rc] = @ + 1] /\ puts' = [puts EXCEPT ![rc] = @ + 1]
  /\ UNCHANGED <<phase, avail, held, paid, bank, net, replies, attempts, lease, sent, now, lock, rseen, seen>>

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<phase, avail, held, paid, bank, net, replies, attempts, lease, sent, recs>>

Next ==
  \/ Tick
  \/ \E a \in Acts : Reserve(a) \/ Send(a) \/ Stale(a) \/ Sweep(a) \/ Resolve(a)
  \/ \E m \in net : Deliver(m) \/ Reject(m) \/ Drop(m)
  \/ \E r \in replies : Settle(r) \/ Release(r) \/ LoseReply(r)
  \/ \E rc \in Recs : AdminPut(rc)

Spec == Init /\ [][Next]_vars

\* ---- what must always hold ----
InFlight == {"sending", "unknown"}
\* every fund balances on its own
MoneyConserved == \A f \in FundNames : avail[f] + held[f] + paid[f] = Funds
\* the bank never pays an action whose money was given back
NoPaymentWithoutEscrow == \A a \in Acts : bank[a] => phase[a] \in {"sending", "unknown", "settled"}
\* nothing is recorded as paid that the bank does not have
SettledMeansPaid == \A a \in Acts : phase[a] = "settled" => bank[a]
PaidCount == \A f \in FundNames : paid[f] = Cardinality({a \in Acts : FundOf[a] = f /\ phase[a] = "settled"})
\* while a payment is in flight its record is locked to it and nobody has changed it underneath
RecordHeld == \A a \in Acts : phase[a] \in InFlight => lock[WriteOf[a]] = a /\ ver[WriteOf[a]] = seen[a]
\* a lock never outlives its payment
NoLockLeak == \A rc \in Recs : lock[rc] # None => phase[lock[rc]] \in InFlight
\* every order that can still reach the bank left while the record it read had the version the payment
\* was ruled on (an order that left before a change is ordered before it)
NoOrderAfterChange == \A m \in net : ReadOf[m.act] = None \/ m.rv = rseen[m.act]
\* every change to a record is an administrator's or exactly one settled payment's
ChangesAccounted == \A rc \in Recs : ver[rc] = puts[rc] + Cardinality({a \in Acts : WriteOf[a] = rc /\ phase[a] = "settled"})
TypeOK == \A f \in FundNames : avail[f] \in 0..Funds /\ held[f] \in 0..Funds /\ paid[f] \in 0..Funds
=============================================================================
